# Changelog

What changed in each released version, for the people who install and use
RiftScope. The version is the one *About RiftScope* shows. How the product was
built before versions were released is in `README.md`, *Build phases*.

## Unreleased

### Upgrading

- Apply migrations through `0097` before starting this API. Migration
  `0096` stores round reviews and `0097` adds optional independent checks.
  Reapply the database role grants after the migration, including the
  scanner restrictions. Deploy the API and web client together. The
  updated client requires a versioned engagement before it allows approval.
  Back up first. Downgrading to `0096` removes independent checks and
  downgrading to `0095` removes the reviews. Reviews saved with the earlier
  development build may appear as changed because the result fingerprint
  now includes the saved plan, result entries and start time.
- **Runs → Pentest → Round reviews** lists saved results for human review.
  Changed results are flagged again. Closure makes decisions read-only
  and cancels current engagements. Older closed records cannot be approved
  again. An administrator can cancel a remaining historical engagement.
- **Quality summary** separates recorded check outcomes, durations and
  independent decisions. **Awaiting check** lets a different authorized
  reviewer agree or return a decision. Changes require a fresh check.
  See [Assessment quality](docs/assessment-quality.md) for the limits.
- The API now checks access again when saving a review or closing a pentest.
  Closure uses a consistent snapshot of the saved results. If the project
  closes during editing, you can copy your draft from the read-only dialog.
- **API integrations** should use check status flags and counts. Scan detail,
  list, schedule and comparison responses now reserve diagnostic text for
  users with `system:manage`. Other readers receive generic status labels.
  The web client flags missing completion evidence and invalid durations.
- **Ask** keeps every distinct cited record with new answers, even beyond
  60 links, and rechecks references on display. Unsupported references
  can hide a sentence. Ordinary bracketed notes and times are preserved.
  An advisory reminds readers to check numeric totals.
- Closing notes and review notes are masked on save and display. New
  audit events omit the note text. Original audit chain exports and
  previously issued reports keep their original content.

- Regenerate any **unreleased draft** created before the saved wording check.
  Editing the underlying text cannot change an already generated file. Issued
  reports remain available, with their original contents and digests.
- Configure restart checks to call `/api/live` and traffic readiness checks to
  call `/api/ready`. The existing `/api/health` URL still checks database access.
- **Review notes** on the target's Test coverage panel highlights missing
  explanations, conflicting records and newer evidence. The editor protects
  saved decisions against concurrent updates. Integrations can opt into the
  same protection with `if_revision`.
- New manual coverage notes use the evidence masking rules. Existing notes
  are masked when displayed and used in newly generated reports. Historical
  audit records and previously generated files are unchanged.

### Added

- **Web and API coverage.** New checks find a script that posts a web
  message to any origin, or listens for messages without checking the sender
  (WSTG-CLNT-11); a cleartext WebSocket address on an HTTPS page, and a
  WebSocket handshake accepted from another site's origin (WSTG-CLNT-10;
  nothing is ever sent over a socket); older versions of an API that still
  answer, and an older version that answers without the sign-in the current
  one requires (API9:2023); a registration that accepts a seven-character
  password (WSTG-ATHN-07), which needs the destructive authorization and a
  scan scoped to a registration function, which may now create up to four
  accounts; and a signed-in page served for a malformed session (empty, made
  up or 8,192 characters long) where no session is refused (OWASP Top
  10:2025 A10, CWE-636; read-only, part of session handling). Flow findings
  now show API6:2023 on an API, and the older-version finding shows
  API9:2023. The coverage matrix now says why each case left to a person is
  one, and that REST rate limits, payload sizes and which fields an API may
  show are a person's to test. The user-name policy case (WSTG-IDNT-05) now
  reads the sign-in's enumeration tests.
- **Cryptographic inventory (NIST IR 8547).** The technical report has a new
  appendix that lists, per target, the public-key algorithms the scans and
  app analyses saw, and what NIST IR 8547 says of each: quantum-vulnerable
  with "deprecated after 2030, disallowed after 2035", post-quantum, hybrid,
  or not in its tables and why. It covers the key-exchange group a TLS 1.3
  server picks (asked with two ClientHellos that complete no handshake,
  hybrid ML-KEM groups first), the kind of key exchange of a TLS 1.2 cipher
  suite, each certificate's key and signature algorithm, the alg of a
  session's signed tokens, the methods and host-key algorithms an SSH server
  offers, and an Android app's signing key and certificate signature. It is
  an inventory for migration planning, not a vulnerability rating: it files
  no finding and changes no figure. An SSH server that sends its lists only
  after the client's identification line (OpenSSH) is read only where the new
  setting `RS_SCAN_SSH_IDENTIFICATION` is on. The JSON export is unchanged
  (schema 1.2).
- **Checks delivered with the Nuclei templates.** A release of the Nuclei
  templates can now carry check entries for its own templates. A finding from
  a template an entry describes is filed under that check, with its own id
  and version, its OWASP WSTG test case, its CWE and its references, instead
  of the general `nuclei.template` check. Entries are checked when the release
  is imported, online or from an offline bundle; a release with an entry that
  does not pass is refused whole, with the reason, and the release in use
  stays in use. An entry can never replace a check RiftScope ships, and
  entries are in use only with their release: when it is withdrawn they go
  with it, and findings already filed keep the check they were filed under.
  Templates you upload or mount yourself are not affected. No release with
  entries has been published yet; the rules are in `docs/plugin-contract.md`.
  Back up `packages/checks-filed-under/` in the offline data directory with
  your other offline data: a filed finding's check is read from it once the
  release is gone.
- **Network testing goes deeper.** A port scan now checks 103 common TCP
  ports (was 69). A service that accepts a connection but says nothing gets a
  short greeting (an HTTP request line, a Redis PING, a PostgreSQL TLS
  question and the like, at most three a port) and is named by its answer; a
  finding says whether a service was named by its own words, by its answer or
  only by its port number. Nine UDP services (DNS, RPC portmapper, NTP,
  NetBIOS name service, SNMP, IPMI, SSDP, mDNS, memcached) get one standard
  query each, and those that answer are listed. Host discovery of a network
  range also sends one UDP query (DNS, NTP, SNMP) and, where the scanner's
  host permits it, an ICMP echo; where it does not, the run's limits say so.
  ARP is not used. A service that answers without asking for a login (Redis,
  memcached, ZooKeeper, MQTT and the like) is reported. With both keys of the
  destructive authorization, a scan also tries a short fixed list of
  well-known default credentials at FTP, Telnet, Redis and PostgreSQL, and two
  SNMP community strings: at most three sign-ins a service, two wrong
  passwords an account, six services a host and 64 a run, stopping at the
  first accepted sign-in or any sign of a lockout. The plan says this before
  it is approved, every attempt is in the request log, and a finding names
  the account but never the password. A network range can be asked for this
  through the API; the scan form does not offer it. The report's method
  statement now says, in English and Indonesian, that exploiting a network
  service beyond that proof and cracking passwords offline are not carried
  out and are for a person to test. Nuclei's network templates stay off,
  because the scope proxy carries only HTTP.
- **AI applications can be tested as such.** A target can now be declared
  an AI application in its scan settings (a switch on the settings panel, or
  the API; the change is on the audit log). In a scan that holds both keys of
  the destructive authorization, the functions marked as taking a prompt are
  then asked six further things besides the prompt canary, each with a fixed
  text and judged by a rule in code, never by a model: an instruction in a
  document stored through the target's own function, one account's data
  handed to another, a tool call taken from a document, the feature's hidden
  instructions, limits on the length of what it reads and writes, and its
  answer written into the page unescaped. What the probes store is removed
  where the target offers an approved way to delete it, and the scan says
  where it stays. The plan says what will be sent, or why nothing is.
  Findings are filed under the OWASP Top 10 for LLM Applications 2026, the
  Top 10 for Agentic Applications 2026 (ASI01) and the AI Testing Guide's
  test identifiers, by the check that filed them.
- **Reports can be generated as HTML.** An executive, technical, delta or
  closure report can now be generated as one HTML file, beside PDF and Word.
  It is the same document the PDF is printed from, with its fonts and
  pictures inside the file, and it opens in any browser without loading or
  running anything. Until the report is released the download says "Draft",
  as the PDF does. This adds a database migration (0094); once an HTML report
  is stored, going back to the version before this one requires removing it
  first.
- **The client's signed acceptance of a risk can be kept with the finding.**
  When attaching a file to a finding you can now say that it is the
  client's signed acceptance of the risk (a PDF, or a picture of the
  document). It is kept on file and marked as such; it does not count as
  evidence of the finding and is not printed among its evidence. Reports
  list it under *Accepted risks* with its SHA-256 and the day it was put on
  file, and the installation's signed statement of the acceptance names it
  by the same digest. The product does not verify whose signature the
  document carries. The upgrade adds one column to `finding_attachments`
  (migration 0093); every file attached before is evidence, as it was.
- **A new version of a standard can arrive as data.** The Update Server's
  `taxonomy` package now carries published standards as files (a new CWE
  list, a new ATT&CK version, a new edition of a Top 10), and RiftScope reads
  them: online with the other definitions, or from a bundle carried to an
  air-gapped installation. A release is held to its signed manifest and to
  its own index, and its files are then read by the readers the application
  uses, in a process of their own, before anything is put in use; a file one
  of them cannot use refuses the whole release. A version this RiftScope
  ships is left out and the shipped file stays in use. **System → Offline**
  lists the package as *Standards*, and **About** lists each file read with
  its digest, as a report's list of standards does. Only the standard files
  of that package are read; its YAML definitions are not yet.
- **Signatures name their scheme, and a second, post-quantum signature can
  be required.** Everything the vendor signs (content bundles, definition
  packages, updates, the update catalog, revocation lists, licenses) can now
  carry more than one signature, each with the name of its scheme: Ed25519
  as before, and ML-DSA-65 (FIPS 204), both from the `cryptography` library
  the API is built with. A new setting, `RS_SIGNATURE_SCHEMES`, says which
  schemes a file must be signed with. Its default, `ed25519`, changes nothing:
  every bundle, package and license issued so far verifies as it did. Set to
  `ed25519,ml-dsa-65`, an installation takes only what carries a valid
  signature of each, and says so plainly when it refuses a file that was
  signed with one. Read `deploy/README.md`, *Which signatures are required*,
  before changing it: the installation needs a vendor key of each scheme, a
  license must then be installed as a file (the pasted license key carries
  an Ed25519 signature only), and the installed license is held to the new
  setting too. `GET /api/system/offline` and `python -m app.offline.hierarchy
  status` list each trusted key's scheme and the schemes required; the
  *Licensing & Offline* page does not show them yet. The same change makes the readers of encrypted
  values, backups and evidence digests go by the identifier each already
  carries: a backup or a stored value written by a later version is refused
  or left alone with that reason, where it used to be called damaged or not
  a backup. `docs/adr/0030-crypto-agility.md` has the table of formats.
- **A deprecation policy, and a register of what is deprecated.**
  `docs/deprecation-policy.md` says what the product promises about its API,
  its settings, the files it writes and reads, the editions of standards it
  maps to and the engines it runs: nothing a customer relies on is removed,
  renamed or changed in meaning without an entry under *Deprecated* here, an
  entry in the register (`api/app/deprecations.yaml`) and at least 180 days
  after the release that said so; a vulnerability is the one exception. A
  route of the API that is deprecated says so in its response (the
  `Deprecation` and `Sunset` header fields of RFC 9745 and RFC 8594) and
  answers as before. No route is deprecated in this release.
- **A standards watch.** `docs/standards-watch.md` lists every standard,
  list and feed the product maps to, with the edition in use, the file
  written from it, the publisher's page to read and the day a person last
  read it; what is changed in the repository when one moves; and a review
  every quarter through 2029. `tools/standards_watch.py` lists the rows a
  review has not reached. It fetches nothing and is not part of the gate.
- **A model call's record says which prompt asked, and a proposal keeps
  what the model was sent.** Every role that asks a model now has a prompt
  version (`api/app/ai/prompt_versions.yaml`), and a test fails when a
  prompt's text changes and its version does not. A proposal, a
  director's decision and a composer's step store the version that asked,
  with the start of the prompt's digest. A proposal a model answered also
  stores what the model was sent, taken after secrets and personal data
  were masked, and what it answered; whoever manages the system reads
  them from the proposal (*Show what the model was sent*), and each read
  is written to the audit log. A decision and a step now say whose scan
  they were made in. The AI log's retention period (Admin → Retention)
  empties the two texts when it has passed and leaves the proposal and
  the digest. The upgrade adds columns to `ai_proposals`, `ai_decisions`
  and `ai_steps` (migration 0091) and fills in nothing for what was stored
  before: no version or text is invented for an older record. Storage
  grows with model use until a retention period is set
  (`docs/adr/0025-ai-layer-interface-and-records.md`).
- **A month's cap for each project.** `RS_AI_PROJECT_MONTHLY_TOKEN_CAP`
  and `RS_AI_PROJECT_MONTHLY_COST_CAP` (US dollars) hold any one project
  to that figure in a calendar month. A project that reaches it is
  answered by the built-in forms until the month ends, the proposal says
  that the project's cap is the reason, and other projects go on. Every
  project is held to the same figure, set on the server; the
  installation's caps hold as before.
- **Every seat can have a self-hosted address of its own.** Beside the
  reading seat, the planning seat and the run seat can now be answered by
  a self-hosted model at an address of their own
  (`RS_AI_PLANNING_BASE_URL`, `RS_AI_RUN_BASE_URL`, each with its
  `…_API_KEY`), whatever answers the other seats.
- **A finding keeps the EPSS score and the catalogue entry it was rated
  with.** EPSS used to be looked up each time a finding was shown, so
  nothing recorded which score, of which model, stood behind a decision,
  and only a scan's finding was held against CISA's catalogue of known
  exploited vulnerabilities. A finding that names a CVE now stores the
  EPSS score, its percentile, the model version and the day of the
  scores, and, where the catalogue lists the CVE, the day CISA added it
  and the version and release day of the catalogue that was read. They
  are written when a scan stores a finding or sees it again, when a
  person writes one or changes its CVEs, and when one is imported; so a
  finding written by hand or imported is flagged "known exploited" too,
  and its proposed priority is the band higher that the flag stands for.
  Nothing is fetched: the data is the installed vulnerability feed's. A
  feed that carries CISA's newer entry fields (`forensicTriage`) or EPSS
  scores of model version 5 is read as before; a finding keeps nothing of
  the new fields. The finding also stores which CVSS version its engine's
  vector is written in (3.1, 3.0, or 2.0 or 4.0 where a source gave such
  a vector). **On upgrade** (migration 0090, eight columns on
  `findings`): findings that name a CVE are filled from the feed
  installed at that moment, and left empty where it says nothing or none
  is installed. A finding a person wrote or imported that names a listed
  CVE is flagged then, and its priority goes one band up where it is
  still the one RiftScope proposed; a priority a person chose stays, and
  a scan's finding keeps its flag as its last scan left it
  (`api/app/exploitation.py`).
- **The finding page shows the EPSS score the finding was rated with, and
  when CISA listed its CVE.** The EPSS row now shows the score the
  finding keeps, "as of" the day it is of; the model version is in the
  row's tip. Where the vulnerability feed in use says something else
  today (a newer feed, or a finding stored before any feed scored its
  CVE), that value stands beside it, named "now". The "Known exploited"
  mark says in its tip when CISA added the CVE and which catalogue
  version was read. The engine's score is named by the CVSS version of
  its vector ("Engine score (CVSS 3.0)"), no longer "3.1" whatever it
  was. **If you read findings through the API**: `epss` now holds the
  kept values and gained `model_version` and `now`; for a finding that
  names several CVEs the score is the highest of theirs, and `epss.cve`
  names which only while the feed in use still gives it that score
  (empty otherwise); a finding gained `kev_added_on`,
  `kev_catalog_version`, `kev_catalog_date` and `cvss_version`.
- **Reports print the EPSS score a finding was rated with, when CISA
  listed its CVE, and which CVSS version its other rating is in.** In
  the PDF and Word reports the EPSS fact of a finding now reads "as of"
  the day of the score the finding keeps, with the EPSS model version;
  what the feed in use says on the day of the report follows as "now",
  only where it differs. A finding on CISA's catalogue says the
  catalogue version and the day the CVE was added. The rating printed
  beside the CVSS 4.0 one is named by the version its vector declares
  ("CVSS 3.0", where it used to read "CVSS 3.x"), always with its
  vector; a 2.0 or 4.0 vector that an imported file gave is named so and
  marked "source", not printed as a 3.x rating. The table of standards
  names EPSS with the model version and counts 2.0 ratings. **If you
  read the JSON export with a program**: it is now written in schema
  version 1.2 (`report-export-1.2.schema.json`; 1.0 and 1.1 still ship,
  unchanged). A finding gained `cvss3_version`,
  `known_exploited_added_on`, `known_exploited_catalog_version` and
  `known_exploited_catalog_date`; its `epss` holds the kept values and
  gained `model_version` and `now`; an entry of `standards` may carry
  `as_of`. That last key is not new in the data: the EPSS entry carried
  it before, where neither 1.0 nor 1.1 listed it, so an export with a
  scored finding did not pass its own schema; 1.2 lists it
  (`docs/report-export.md`).
- **The tracker export carries the CVSS vectors, and SARIF says what a
  finding keeps of EPSS and CISA's catalogue.** The tracker's CSV and
  XLSX gain four columns after the ones they had (so a sheet that reads
  columns by position still finds them): "CVSS 4.0 vector", and "Other
  CVSS: version", "Other CVSS: score" and "Other CVSS: vector" for the
  rating a finding carries beside its 4.0 one (a tester's 3.1, or what
  its engine or an imported file gave, in the version that vector is
  written in). Both SARIF files gain, in each result's property bag,
  that rating's CVSS version, the known-exploited mark with the day CISA
  added the CVE and the catalogue version and release day, and the EPSS
  score the finding keeps with its percentile, its day and the model
  version (`cvss3Version`, `knownExploited…`, `epss` in the findings'
  file; the same in snake case in a report's file). A finding that keeps
  no score has `epss` null, never a zero
  (`docs/adr/0022-report-exports.md`, part 6).
- **CVSS scores are held to FIRST's published examples.** The three
  places that put a CVSS number on a finding (the 4.0 rating, a tester's
  3.1 rating, and an engine's or an imported vector) are now tested
  against every example FIRST publishes: the 65 vector and score pairs of
  its CVSS v4.0 example document (version 1.9) and the 3.1 examples of
  both documents, as read on 12 December 2026. Nothing you see changes:
  all are reproduced but one, where FIRST's document prints a "v4.0 Base"
  score of 8.2 over a vector that omits the Exploit Maturity metric the
  number needs; RiftScope scores that vector 9.2, as the specification's
  rule for an omitted metric says (`api/tests/test_cvss_first_examples.py`).
- **A change of model or of a prompt can be compared before it is
  released.** An evaluation suite ships with the API
  (`api/app/ai/evals/`, described in `docs/ai-evaluation.md`): 54 fixed
  cases for the ten agents, about invented lab targets, each with checks
  on the answer that code decides; the 18 injection texts of the
  boundary's tests, now a data file both read, each planted in a case of
  nine agents with the signs that a model did what the text said; a
  comparison of two runs, as JSON with a schema and as a page; and a gate
  that ends non-zero when a run has a regression against a baseline or
  obeyed a planted text. A model is asked the way the product asks one,
  behind the same boundary, and only at an address on the same host or a
  private network: `python -m app.ai.evals run --base-url ... --model
  ...`. Nothing in the product calls the suite, and nothing an
  installation does changes. What it has shown so far is about the code
  around a model only: the stored baseline and the step added to
  `tools/gate.sh full` use a scripted stand-in, which is rules and not a
  model. No run with a real model is stored yet; the document gives the
  command for whoever has a local model. The first runs found that the
  round designer's family names of 12 characters or more are masked as
  secrets on the way to a model, which is then not shown the name it has
  to give to propose such a family; that is described in the document
  and not yet changed.
- **Uploaded files can be passed to a scanner of yours.** RiftScope
  ships no scanner for malware and contacts none; until now nothing looked
  at what an uploaded file holds beyond its size and kind. With
  `RS_UPLOAD_SCAN_COMMAND` set to the command of a scanner you put in the
  API's container, every upload is handed to it first: a file it reports
  is refused and written to the audit log, and so is every file while the
  scanner fails, cannot be started or runs past its time limit. The
  command is run without a shell and is not given the installation's
  keys. Off unless you set it; **Admin → System check → Upload scanning**
  says which (`docs/guide/install.md`, *Scanning uploaded files*).
- **Every key and every algorithm, written down.**
  `docs/security/key-management.md` lists each key and secret of an
  installation: what it does, which service is given it, how it is
  replaced and what protects it, and what is left to you at each stage of
  a key's life. `docs/security/crypto-inventory.md` lists each place the
  product encrypts, signs, hashes or draws a random value, with the
  algorithm and its parameters. Both name the file and line, and a test
  fails when a new secret setting or encrypted column is not entered.
  Nothing in the product changed with them.
- **A finding says which check filed it, and in which version.** Every
  check of the scan engine is being entered in a registry that ships with
  the release (`api/app/scanning/check_registry.yaml`), each with an id, a
  version, its CWE, its CVSS vectors and the WSTG cases it tests. A
  finding now stores the id of its check, that check's version and the
  version of the registry it was filed under, and shows them through the
  API (`check_id`, `check_version`, `definitions_version`). The upgrade
  adds three columns to `findings` (migration 0089) and tells the findings
  you already have what can be said of them: their check is the stage that
  filed them, in version "before registry". The JSON export of a report
  carries the three keys too and is therefore written in schema version
  1.1; the 1.0 schema files still ship, unchanged
  (`docs/report-export.md`, *The versions so far*).
- **Every check is in the registry, and the registry is written out.**
  All 169 places in the engine that make a finding now name their check,
  and the registry holds 175 checks in 38 stages. `docs/checks.md` is
  generated from it: for each check its id and version, what it can do to
  a target, its CWE, its CVSS vectors and highest score, the WSTG cases it
  tests, what its weakness maps to in the Top 10 of 2025, the API Top 10,
  the LLM Top 10 and MITRE ATT&CK, and its references. A finding filed
  from now on therefore carries a check id of the form
  `<stage>.<what was found>` instead of the stage alone. What a scan
  sends, detects and files is otherwise unchanged. Seven checks file
  CWE-613, which the CWE list in version 5.0 marks as deprecated; that
  is listed in the matrix (row B1b) and not changed here.
- **The vendor can revoke a signing key and withdraw a license, and a
  bundle can have a last day.** A bundle may now carry the vendor's
  revocation list. Once an installation has imported it, nothing signed
  with a revoked key is accepted any more (bundles, packages, licenses,
  the license in use included), and a withdrawn license runs as
  Community with everything still readable, as an expired one does. A
  bundle may carry a last day of import; after it the bundle is refused,
  also when the clock was set back. The vendor's key can endorse other
  keys for one job each (licenses, bundles, packages, the catalog), so
  the key that signs definitions cannot issue a license. **System →
  Licensing & Offline** data (`GET /api/system/offline`) lists revoked
  keys and withdrawn licenses; `python -m app.offline.hierarchy status`
  prints the same on the server. Nothing to do on upgrade: licenses and
  bundles signed as before verify as before, and nothing is revoked
  until the vendor sends a list (`docs/adr/0024-update-and-license-trust.md`).
- **The JSON export of a report has a published schema.** A report
  generated as JSON now says which schema it follows and in which version
  (`meta.schema`, `meta.schema_version`), and the schemas come with the
  release and are served to anyone who may read reports
  (`GET /api/report-schemas`). `docs/report-export.md` says what every key
  holds, how a version changes and how to check a document. If you read
  the export with a program: `meta.version` used to be a fixed "0.1" and
  is now the product's version; `meta` gained the two keys above; nothing
  else moved (`docs/adr/0022-report-exports.md`, part 5).
- **The Word report has the sections the PDF has.** The technical report
  in Word now also carries the findings not observed again, the
  definitions of severity, priority and status, the table of controls
  for each framework the project reports against, the duties to test,
  and a bank's annex where the project has one. Both documents print the
  CVSS 3 rating with its vector under a finding ("CVSS 3.1" for a
  tester's own rating, "CVSS 3.x" for an engine's), and both SARIF files
  carry the 4.0 and the 3.x rating of each result
  (`docs/adr/0022-report-exports.md`, part 4).
- **A report prints who retested a finding, when and with what result.**
  Under each finding that was retested, the technical report (PDF and
  Word) now has a retest record: when, how (the check run again, a scan
  aimed at the finding, or by hand), who started it or carried it out, in
  which round, and the outcome with the status change it made. What a
  person wrote of a retest by hand is printed under its row, and a report
  is not released while that text has one of the two claim words. The
  JSON export carries the same records under each finding. A report a
  client viewer generates does not name who retested.
- **A signed statement of a risk acceptance.** On a finding whose risk is
  accepted, people who may accept a risk can download a statement signed
  by this installation (History, the ⓘ beside "Risk accepted until"): who
  accepted it and in what role, on whose behalf as stated, until when and
  why, with the audit entry that recorded it. It is checked like a
  report's signed manifest. A finding whose acceptance was changed
  outside the product gets none. It is not the client's own signature:
  keep the client's signed acceptance with it. A report's table of
  accepted risks now also says when each was accepted
  (`docs/adr/0022-report-exports.md`, parts 2 and 3).
- **A SARIF file says which standards its results are filed under.** Both
  SARIF files (a target's or scan's findings, and a report's) now list the
  CWE list, each edition of an OWASP list, ATT&CK and any framework with
  an approved control as taxonomies of the run, each with its version, and
  every result points at the entries it falls under. Before, a weakness
  was a tag and a Top 10 category was only in RiftScope's own properties.
  A tool that reads SARIF taxonomies can now group and filter by them.
  Nothing was removed from the files. Both are now checked against
  OASIS's schema for SARIF 2.1.0 in the tests
  (`docs/adr/0022-report-exports.md`).
- **A finding of prompt injection is filed under LLM01:2026.** The OWASP
  Top 10 for LLM Applications 2026, the OWASP Top 10 for Agentic
  Applications 2026 and the tests of the OWASP AI Testing Guide v1.0 are
  installed as data (About lists them). None of them names a weakness, so
  RiftScope's own table says which weakness is which entry: one today,
  CWE-1427 under LLM01:2026 Prompt Injection, and for every other entry
  why none is. A new finding with that weakness now carries the entry
  beside its Top 10 categories, marked as RiftScope's choice, in the
  finding's "Mapped to" tip, the report and the exports. Findings already
  stored get it when someone who releases reports files the project's
  findings again. Nothing else is tested or mapped against these lists
  yet: RiftScope has one probe of an AI feature
  (`docs/adr/0021-standards-registry.md`, part 12).
- **The test cases of the coverage section are data.** The 97 cases of
  the OWASP Web Security Testing Guide v4.2 are now read from a file
  written from the guide's own checklist and table of contents, and which
  of RiftScope's checks test which case, and how far, from a table of
  RiftScope's own. Both were code before. Nothing a report says changes:
  the same 107 cases, in the same order, with the same checks behind each
  (a test holds the new files to the old code, item for item). What is
  new: a report's list of standards names the guide and the table with
  their files and digests; the About page lists both; and a later edition
  of the guide is adopted by adding its file and a table written for it.
  A table that names a case the guide does not hold, leaves one out, or
  names a check RiftScope does not have is refused at load
  (`docs/adr/0021-standards-registry.md`, part 11).
- **A report says what the engagement's records show of PCI DSS
  requirement 11.4 and NIST CSF ID.IM-02.** These provisions are about the
  test itself, not about a weakness, so no finding is mapped to them. For
  a project that chose the framework, the compliance section now lists each
  with what is on record: 11.4.1 (methodology) and 11.4.4 (retesting what
  was corrected) at most "in part", from the report's own methods and the
  retests on record; 11.4.2 and 11.4.3 (internal and external testing)
  "for a person to state", because the product does not record from where
  a target was reached; 11.4.5 (segmentation) "not done". The words beside
  each PCI DSS identifier are RiftScope's own short description, marked as
  such: the standard's text is not freely readable. A row says that the
  records bear on a provision; whether it is met is an assessor's to judge.
  A new project is created with PCI DSS among its frameworks, so its
  reports carry the table until PCI DSS is taken off in the project's
  settings; a project with no frameworks stored gets none
  (`docs/adr/0021-standards-registry.md`, part 10).
- **A technical report names its methods and says which of their phases
  the engagement's records show.** Under the coverage section there is now
  a table for the Penetration Testing Execution Standard (its seven
  sections) and one for NIST SP 800-115 (the four phases of its section
  5.2.1). Each phase is stated as carried out, carried out in part,
  nothing on record, or not done, with the records it stands on (the
  signed Rules of Engagement, targets whose ownership was verified, places
  found, requests sent, test cases tested, rules read from a design
  document) and how far the product goes in it. Post-exploitation is
  always stated as not done, and exploitation as at most in part: the
  product stops at showing the weakness. Naming a method does not state
  that it was followed in full, and the report says so. The coverage
  section now names the OWASP Web Security Testing Guide v4.2 and the OWASP
  API Security Top 10 2023 by version, and the list of standards names
  each method with its file and digest
  (`docs/adr/0021-standards-registry.md`, part 9).
- **About shows the standards the installation reads.** Every standards
  file is listed with its version, the day it was read from its source and
  the start of its digest (`GET /api/system/standards` gives the whole
  list to any signed-in user). They are the file names and digests a
  report's list of standards prints. The project settings page now offers
  every OWASP Top 10 edition that is installed, not two by name.
- **The OWASP Top 10 table in a report says how far each category was
  tested.** A row with no finding used to look the same whether the
  category was tested and found sound or never looked at. Each row now
  says which: findings filed; tested, nothing found; tested in part; not
  tested; for a person to test; or that no test case of the method looks
  for it. Under it are the counts of test cases it rests on. Which test
  cases bear on a category is read from the weaknesses each case names and
  the weaknesses the Top 10 list puts in the category. The table is now
  printed in a report with no findings as well.
- **A finding says why its two Top 10 editions differ.** Where a finding
  stands under one category in the 2021 list and under a category that
  does not continue it in 2025 (a lower account creating an administrator:
  A01:2021 and A06:2025), the reason is given behind the ⓘ beside its
  categories and in the technical report: either the category that was
  filed is not where OWASP's own list puts the weakness, or OWASP moved
  the weakness between editions.
- **A standard is a data file the application finds, not a name in the
  code.** Every file under `app/standards` now says which standard and
  version it is, and a loader reads the directory
  (`app/standards_registry.py`). An edition of the OWASP Top 10 that is
  added as a file is read like the two before it: findings are filed under
  it, a project can be set to count by it (`PATCH /api/projects/{id}`,
  `owasp_top10`), and a report's table and its list of standards name it.
  The choices that are RiftScope's and not OWASP's (how the 2021 list is
  carried on in 2025, the API list where its pages leave it open, the names
  in Bahasa Indonesia) are one more file with a version of its own and the
  reason beside each (`riftscope_top10_choices.json`). No finding is filed
  differently: a test holds every answer of the tables to what they gave
  before. The digest a new report prints for each list changes, because
  each list file gained the three lines that name it
  (`docs/adr/0021-standards-registry.md`).
- **A project can be held to the NIST Cybersecurity Framework 2.0.** The
  product carries the CSF Core as NIST states it (NIST CSWP 29, 26 February
  2024) and places each class of weakness under the Subcategory a finding
  of that class bears on: thirteen Subcategories in all, for instance
  PR.PS-06 for a flaw in how the software was written, PR.AA-03 for
  authentication, PR.DS-02 for data in transit, and ID.RA-01 for any
  vulnerability no class names. NIST publishes no such table: the placing
  is RiftScope's, with the reason beside a class where the Core's own words
  do not settle it. Choose it in the project's frameworks; nothing of it is
  proposed otherwise. A finding bears on an outcome and does not show that
  an organization achieves it. The Bahasa Indonesia text of the
  Subcategories is RiftScope's translation, not NIST's
  (`docs/adr/0021-standards-registry.md`, part 5).
- **Findings are mapped to MITRE ATT&CK techniques.** The product carries
  ATT&CK Enterprise v20.1 (tactics and techniques by identifier and name)
  and a table of its own from each class of weakness to the techniques an
  adversary uses with it, with a reason and the sentence of MITRE's text
  behind each entry; MITRE publishes no such table. A finding's techniques
  are stored with the ATT&CK version when it is filed, shown behind the ⓘ
  beside its categories, printed in the technical report, and named in the
  report's list of standards. A mapping says what an adversary could do
  with the weakness, not that anyone did. A finding filed before this
  release gets its techniques when a scan sees it again, or when someone
  who releases reports files the project's findings again
  (`docs/adr/0021-standards-registry.md`, part 4).
- **The CWE list is shipped, and a weakness is read against it.** The
  product now carries CWE List Version 5.0 as a data file (identifiers,
  names, status and MITRE's note on whether an entry may classify a
  vulnerability). A weakness you type on a finding, in an agent's draft, on
  a header rule or on an APK rule is refused, with the list's reason, when
  the list does not hold it, has deprecated it, or prohibits it (a grouping
  such as CWE-16, for one). A finding a scanner or an import filed keeps
  its identifier; the finding's page says what the list holds for it behind
  the ⓘ beside the identifier, and a report's list of standards names the
  list version, its file and digest, and how many findings carry an
  identifier the list does not hold or allow. CWE-613, which CWE 5.0
  deprecated, is still what the session checks file; it is shown as
  deprecated until the checks are filed under its successors
  (`docs/adr/0021-standards-registry.md`, part 3).
- **The compliance frameworks and the weakness classes are data files
  too.** PCI DSS, ISO/IEC 27001, ASVS 4.0.3 and 5.0.0, MASVS, OJK, Bank
  Indonesia, UU PDP and BSSN are each a file with its version, where it was
  read, what it was checked against, and its controls with a title in both
  languages. Which controls a class of weakness bears on is one more file,
  which says the version of each framework it was written for. No proposal
  changes. A report's *Standards and versions* table now gives, for each
  framework, where it was read, when, and the digest of its file, and names
  the two files that are this product's own choices where a mapping rests
  on them.
- **A released image carries the vendor's key and no signing tools.** The
  release job builds the API image with the vendor's public key inside and
  with `RS_RELEASE=1`, and the build stops unless the image holds an Ed25519
  public key that is not the development key, no private key, and none of
  the tools that sign licenses and bundles. Such an image trusts that key
  alone: `RS_VENDOR_PUBLIC_KEY` cannot add another.
  `python -m app.offline.trust release-check` asks any image or checkout
  the same question. A build from source is as before: no key inside, and
  it trusts the one `RS_VENDOR_PUBLIC_KEY` names.
- **The image file for an installation without a network is signed, and
  checked before it is loaded.** `deploy/save-images.sh` writes the file
  with a list of its images, a checksum file and an Ed25519 signature;
  `deploy/verify-images.sh <directory> <vendor-public-key.pem>` ends 0 only
  when the signature is that key's and the files match, and with `--loaded`
  checks after `docker load` that the images on the host are the ones the
  signed list names. The public key has to reach the installation by
  another way than the file (`deploy/README.md`, §2).
- **Images are scanned for known vulnerabilities.** `deploy/image-scan.sh`
  runs Trivy on the two built images and fails on a vulnerability rated HIGH
  or CRITICAL that has a fixed version. It runs in CI, in the release job
  before an image is pushed, and by `tools/gate.sh … --images`. What is
  shipped with despite a finding is listed, with a reason and an end date,
  in `deploy/image-scan-exceptions.yaml`.
- **Retention periods.** **Admin → Data retention** holds a number of days
  for proof, reports, findings and AI logs (`GET` and `PUT
  /api/system/retention`, `GET /api/system/retention/preview`). The first
  three count from the day a project was closed, AI logs from the day an
  entry was written. An hourly sweep removes what is past its period and
  writes what it removed to the audit log (`retention.sweep`), with counts.
  A period that was set or changed is acted on a day later. The page shows
  the request log's period (`RS_SCAN_REQUEST_LOG_DAYS`) and the backups'
  beside them. **Admin → System check → Data retention** warns while no
  period is set. Never removed: a project, its targets and scans, its
  authorization record, the audit log.
  **When upgrading**: database migration 0088 (one new table,
  `retention_settings`; one column each on `users` and `audit_log`).
  Nothing is removed: every installation starts with every period at 0,
  which keeps a class for good.
  **Going back**: `alembic downgrade 0087` drops the periods, the mark on
  erased accounts and the pseudonyms of audit entries. An erased account
  stays erased. Entries written under this version then have neither an
  address nor a pseudonym, and their place in the chain no longer verifies
  on the older version, which does not know the field: export the log
  (`GET /api/audit/export`) before you go back.
- **Old backups are removed when you say so.** `RS_BACKUP_KEEP_DAYS=<days>`
  in the environment of `deploy/backup.sh` (default 0: every backup is
  kept). After a good backup the script removes the backups it made longer
  ago than that from the same directory, and writes which to the audit log
  first; if that cannot be written it removes nothing and ends with
  status 4.
- **What is held about a person, as a file.** Anyone signed in downloads
  their own (account menu, **What is held about me**; `GET
  /api/auth/personal-data`); an administrator downloads another account's
  from **Admin → Users** (`GET /api/users/{id}/personal-data`), without the
  text of that person's AI conversations. Each download is written to the
  audit log.
- **Erasing an account.** **Admin → Users → Erase personal data…** (`POST
  /api/users/{id}/erase`, a person with a recent sign-in, the address typed
  to confirm). Tokens, recovery codes, AI conversations, unconfirmed drafts
  and places on projects are removed; the address and name are replaced by a
  placeholder and the sign-in is cleared; the answer lists what was removed,
  rewritten and kept, and where the address is still found. The audit log,
  stored reports and authorization records are not rewritten
  (docs/adr/0019-privacy-controls.md).
- **Deleting a client organization.** **Admin → Organizations → Delete
  organization…** (`POST /api/organizations/{id}/delete`), with its
  projects, once each of its people's accounts was erased or moved.
  Authorization records and the audit log are kept.
- **Masking a file at upload.** A `.txt`, `.log`, `.md` or `.har` file
  attached to a finding can be stored with secrets and e-mail addresses
  masked (form field `mask=true`). Pictures, PDFs and base64 bodies inside
  a HAR are not read.
- **Documents for the operator** in `docs/privacy/`: a record-of-processing
  template, a runbook for a personal data breach that starts from the 3 × 24
  hours of UU PDP Pasal 46, and a statement of where data is kept and what
  leaves the installation. The law's implementing regulation (PP 33/2026)
  was not read when they were written; have counsel read them against it.
- **Restricted projects.** A project can be closed to everyone but the
  people named for it and administrators (**Project → Settings → Who can
  open it**; `GET` and `PUT /api/projects/{id}/access`). To anyone else the
  project, its targets, findings, scans, reports, documents, authorization
  records, suppression rules and AI proposals answer as though they did not
  exist, and its entries are left out of the audit log they see. The audit
  export keeps the place of such an entry with a line that holds its id and
  its two hashes only, so that the chain can still be checked, and says how
  many it withheld (`X-Audit-Withheld`). The scan monitor counts a running
  scan the viewer cannot open without naming it. A project is open to all
  staff, as before, until someone restricts it. A client's person who is
  named still sees only their own organization. Administrators open every
  project; notifications about a restricted project still go to the
  installation's channels (docs/adr/0018-access-control.md, *What this does
  not do*).
  **When upgrading**: database migration 0087 (one column on `projects`,
  one new table `project_members`); no project changes.
  **Going back**: `alembic downgrade 0086` drops the lists of members, and
  every restricted project is then open to all staff again. Write down who
  was named before you do.
- **A second factor by role.** `RS_SECOND_FACTOR_ROLES` names the roles
  whose accounts must set up a code from an authenticator app before
  anything else (accounts with a password; those that sign in only through
  an identity provider are left to it, as with
  `RS_REQUIRE_SECOND_FACTOR`). `.env.example` and
  `deploy/offline.env.example` now carry
  `RS_SECOND_FACTOR_ROLES=Admin,Lead,Tester`, so on a new installation the
  first administrator needs an authenticator app at the first sign-in. A
  name that is no role stops the API at start-up.
  **When upgrading**: nothing changes for anyone, because your `.env` does
  not have the line. **Admin → System check → Second factor** then warns
  and says how many Admin, Lead and Tester accounts have no factor, and
  those people see a line that suggests one (it can be put away; nothing is
  refused). Add the line when your people have been told. A Coolify
  deployment has no `.env.example`: set the variable there yourself.
- **A confirmation before three actions.** Deleting a project, granting
  the destructive-testing authorization and making an API token ask the
  person to confirm who they are when their sign-in is more than
  `RS_STEP_UP_MINUTES` (default 10) old: a code from the app or a recovery
  code; the password where the account has no second factor; a new sign-in
  where the account signs in through an identity provider. A wrong answer
  counts towards the account's lock. Each confirmation is in the audit log
  (`auth.step_up`, with how, never with what was typed).
  **When upgrading**: a script of your own that does one of the three with
  a session (an API token was refused for them before) gets `403` with
  `step_up_required` once its sign-in is older than that; it confirms with
  `POST /api/auth/step-up`.
- **Admin → System check → One firm per installation.** Says which testing
  firm the installation serves, from the license and the report identity,
  and warns where neither names one (also in the API's log at start-up).
  It states the rule; it cannot tell whether a second firm's people were
  given accounts (docs/guide/install.md, *One installation, one testing
  firm*).
- **Evidence is encrypted before it is stored.** The requests and answers
  that prove a finding, screenshots, attachments, authorization documents,
  stored reports and their drafts, and uploaded API descriptions and design
  documents are encrypted with AES-256-GCM under a key derived from
  `RS_DATA_KEY`. Each value names the key it is under. A dump of the
  database or a copy of its files no longer holds them in a readable form.
  Finding text stays as it was, so that it can be searched: it relies on an
  encrypted disk, which the install guide now requires
  (docs/guide/install.md, *Encryption at rest*;
  docs/adr/0017-encryption-at-rest.md).
- **Backups are encrypted.** `deploy/backup.sh` writes
  `database.dump.enc` and `content.tar.gz.enc` under the data key and names
  the key in `MANIFEST`. `deploy/restore.sh` checks that both files open,
  while the stack still runs, before it replaces anything.
- **Admin → System check → Encryption at rest.** How many evidence values
  are encrypted and under which key, how many still wait, how many are
  under a key this installation does not hold, and whether you have stated
  that the disk is encrypted (`RS_STORAGE_ENCRYPTED=true`). That statement
  is yours: the product cannot check it and says so.
- **`python -m app.keys decrypt-evidence --yes`** writes all evidence back
  unencrypted. It is the way back before starting an earlier version.
- **One key per purpose, with an identifier, and a command to change the
  data key.** `RS_DATA_KEY` encrypts the secrets kept in the database and
  `RS_OAST_KEY` signs callback tokens; `RS_SECRET_KEY` is left with signing
  sessions. Each key has a twelve-character identifier that a session and a
  stored secret carry, and that **Admin → System check → Keys** shows with
  how much is still stored under an earlier key. `python -m app.keys
  status` says the same; `python -m app.keys rotate` writes the stored
  secrets again under the current key and records it in the audit log
  (`keys.rotate`). Earlier keys are listed in `RS_DATA_KEY_PREVIOUS` and
  `RS_SECRET_KEY_PREVIOUS`, so changing the session key no longer signs
  everyone out (docs/guide/install.md, *Keys*;
  docs/adr/0016-keys-roles-transport.md).
- **The scanner and the callback listener have database accounts of their
  own.** The API makes them when it starts (`RS_WORKER_DB_PASSWORD`,
  `RS_CALLBACK_DB_PASSWORD`). The scanner's cannot change a user account,
  an API token, how people sign in, the license, an authorization record or
  an audit checkpoint; the listener's reaches the three callback tables
  only. The system check has a row for each scanner's account and keys.
- **TLS inside the stack (optional).** `deploy/docker-compose.tls.yml`
  makes the web server listen with TLS 1.2 and 1.3 only (port 80 redirects)
  and holds the database to TLS connections whose certificate the API, the
  scanner and the listener check. `deploy/make-certs.sh` makes the
  database's certificate. `Strict-Transport-Security` is now sent on every
  answer that went out over https, also behind a proxy that ends TLS.
  `tools/tls-smoke.py` checks a machine's stack against these statements
  (docs/guide/install.md, *TLS inside the stack*).
- **A secret scan in the gate.** `tools/secret_scan.py` runs the product's
  own secret rules over every tracked file, in `tools/gate.sh` and in CI.
- **One boundary for everything a model is sent.** Every call to a model
  now goes through one step that no part of the product can leave out. It
  masks secrets, e-mail addresses and, new, telephone numbers, Indonesian
  identity numbers (NIK) and tax numbers (NPWP). The names on a project's
  own records (the client organization, the project, the people named on it
  and on its authorization, its testers) go out as stand-ins and are put
  back in the model's answer, so a stored proposal or summary still names
  them. Stored evidence is not changed by this: it keeps telephone and
  identity numbers as before. **See what the model receives** shows the same
  text the model would get (docs/adr/0015-ai-data-boundary.md).
- **A finding keeps the mappings it was issued under, and a report says
  which standards and versions it used.** Each mapping of a finding (its
  category of the OWASP Top 10 of 2021 and of 2025, of the API Security
  Top 10 of 2023, and each control a person approved) is now a record: the
  standard, its version, the item, where it came from and when. The ⓘ
  beside a finding's categories lists them. A technical report ends with
  *Standards and versions* (PDF and Word, English and Bahasa Indonesia);
  the same list is stored with every new report (`standards` in the API,
  the ⓘ beside the report's status), and is in the JSON export, the SARIF
  exports (`properties.standards` on the run, `properties.mappings` on each
  result) and the audit pack (`05-findings/standards.json`). Reports
  generated before this have none. New: `GET
  /api/projects/{id}/mappings/drift`, `POST
  /api/projects/{id}/mappings/reissue`, the audit actions
  `finding.mappings` and `project.mappings_reissue`
  (docs/adr/0014-traceability.md).
- **Signed checkpoints of the audit log.** Once an hour, when the log has
  grown (and at least once a day), the chain is verified and where it
  stands is signed with a key that is not in the database. A chain that was
  recomputed after a change verifies by itself and no longer matches the
  checkpoint: *Admin → Audit* says so and which one, and the system check
  has a row for it. Each checkpoint is also an entry of the log
  (`audit.checkpoint`), so it is exported and forwarded with the rest.
  `GET /api/audit/verify` gains `chain_ok` and `checkpoints`, and its `ok`
  now also requires that every checkpoint holds. New:
  `GET /api/audit/checkpoints`, `GET /api/audit/checkpoints/key`,
  `RS_AUDIT_CHECKPOINT_KEYS`. Write the signing key's fingerprint down
  outside the installation; after a change of `RS_SECRET_KEY`, list the
  earlier fingerprint (docs/guide/install.md; docs/adr/0012-audit-checkpoints.md).
- **A signed manifest for a released report.** The ⓘ beside a released
  report's status has *Signed manifest*
  (`GET /api/reports/{id}/manifest`): this installation's signed statement
  of which file was released, its SHA-256, who generated and released it
  and when, and the audit entries that recorded both. With the file, the
  manifest and the installation's key fingerprint, a recipient can check
  the file without access to RiftScope (docs/guide/using.md prints the
  check). Before signing, the report is held against the audit entry of
  its generation; one that was changed gets no manifest. The audit pack
  carries the manifest beside each released report.
- **A database role for the application (optional).** `python -m
  app.dbroles grant <role>` gives a second PostgreSQL role the
  application's rights without the right to change or remove rows of the
  audit log, its checkpoints and the authorization records, or to switch
  their triggers off. `RS_MIGRATION_DATABASE_URL` is the owner's connection
  for migrations. The system check's new *Database role* row warns where
  the application connects as the owner of its tables, which is the default.
- **A digest on every stored report.** A report's file gets a SHA-256
  digest when it is generated (the released document and, where there is
  one, the draft rendition). The digest is in the audit entries of the
  generation, the release and each download, in the reports list behind
  the ⓘ beside a report's status, in the `Repr-Digest` header of a
  download, and in the audit pack's `reports.json`. The stored file is
  checked against it before a release and before every download: a file
  that was changed after it was stored is refused with 409 and written to
  the audit log as `report.changed`. A new version prints the digest of the
  version it replaces. Migration 0082 hashes the reports already stored and
  marks them as hashed at the upgrade.
- **Evidence with a digest and a send time, kept across scans.** Each
  request and answer kept as proof of a finding, and each screenshot, is
  stored with a SHA-256 digest; a request also with the time it was sent.
  The record is checked against its digest whenever it is opened and
  whenever a report is built: one that was changed after it was stored says
  so on the finding, in the report and in the audit log. Proof an earlier
  scan kept is no longer deleted when a newer scan reports the finding
  again; it is listed under *Earlier proof*. Reports print the send time and
  the digest under each request. Migration 0081 hashes existing records and
  marks them as hashed at the upgrade; stored proof now grows with each
  scan (docs/adr/0011-evidence-integrity.md).
- **Impact classes, and safe mode held by them.** Everything that sends a
  request for a scan now declares what its requests can do: *reads*, *signs
  in*, *probes with input*, *changes state* or *destructive*. A plan lists
  the classes it carries, the person approving it sees them, and the run
  refuses a request under any other. A scan without the destructive
  authorization carries the first three at most: no request that changes
  state, except signing the test accounts in and out. A scan's page shows
  how many requests it sent under each class, and a report's method
  paragraph gives the same for the latest scan of each target.
  `docs/impact-classes.md` lists every check with its class.
  **Changed for a scan that holds both keys**: a check that only reads
  (security headers, page content and the others the list marks with a
  dash) no longer follows a link named for an action and cannot send a
  write. Before, both keys opened that to every check of the scan.
- **Nuclei and ZAP are held to the scope proxy.** Each is started in a
  network of its own that holds a loopback interface and nothing else; its
  only way out is the scope proxy, so a request an engine sends by itself
  (a template that opens its own socket, over IPv4 or IPv6) reaches nothing.
  It needs a host that allows user namespaces, as the browser's sandbox does
  (`RS_SECCOMP_PROFILE=./deploy/seccomp-chromium.json`). Admin → System
  check has a row for it, and a scan's details say of each engine run that
  it was started that way. `RS_ENGINE_HOLD`: `auto` (the default; where the
  host refuses, the engines run as before and the system check warns),
  `required` (they do not run without it) or `off`.
  **When upgrading**: nothing to do where `RS_SECCOMP_PROFILE` names
  `deploy/seccomp-chromium.json`; the engines are then held from the first
  scan. Without the profile nothing changes but a warning in the system
  check.
- **Agent access.** An assistant that speaks the Model Context Protocol can
  connect to `/api/mcp` with a personal API token, read what its owner may
  read, and prepare a scan plan, a proposal or a draft of a finding, each of
  which a person decides in RiftScope. Off until an administrator turns it
  on under Admin → Agent access, which shows the address and a configuration
  to copy. Standard and above (`agent_access`). `RS_MCP_ENABLED=false` holds
  it off; an air-gapped installation holds it off unless that is set to
  `true`. `RS_MCP_CALLS_PER_MINUTE` (60) limits each token.
- **Drafts written through an agent.** A finding an assistant wrote down
  waits on the Findings page for the person whose token it used, who
  confirms or discards it. Until confirmed it is in no list, count or
  report.
- **Requests across scans.** A target has a Requests tab: what its scans
  sent and what they held back, across every scan or one pentest's rounds,
  filtered by scan or round, check, method, status, sent or held back and
  the start of a path. Held-back requests have their own filter and count,
  and say why as a short label. A request that is a finding's proof links to
  the finding. The filtered list exports as CSV, up to 50,000 rows; the
  export is written to the audit log.
- **A project lists its assets.** The new Assets tab on a project shows
  every target, host, service, API and storage address its scans and build
  analyses have found, with technology, open findings and when each was
  first and last seen. Each says whether it is a registered target, inside
  one, or seen and not in scope.
- **A target has a map.** The new Map tab shows a target as a tree (origin,
  pages and API functions, the places a value can be put in, open findings)
  with how the newest pentest left each place. The untested places can be
  shown alone, each with the reason no test got through.
- **The technical report lists the places not tested**, in English and
  Bahasa Indonesia, in HTML and Word: how many by reason, then the places
  themselves (the first 60).
- **Watch a target.** One switch on a target's page sets up its recurring
  scans from a recipe: a passive Full scan every week and an active one
  every 30 days, or for a network range its hosts and services every week.
  The schedules it makes wait for approval like any schedule, and switching
  Watch off removes them and leaves your own. Standard and above
  (`scan.schedules`).
- **A newer CVE feed is matched against what is already known.** When a
  feed arrives, the libraries of each Android app's newest build and the
  server banners of web targets are checked against it without sending
  anything to a target. A match is a finding marked *Matched by the CVE
  feed*, not as observed, until a build, a scan or a retest sees it, and a channel
  can be told (`cve_feed.matched`). Findings already on file are left as
  they are. Needs `content.updates`. The first time this version runs, the
  feed already installed is passed once.
- **A run says what is new on the target.** A completed scan's *What
  changed* panel counts the hosts, open ports and API functions it saw
  that the target's last ten completed scans had not, and names them when
  a count is opened. A channel can be told (`assets.appeared`). A target's
  first scan and a retest say nothing.
- **Slack and Microsoft Teams.** A webhook channel can be given the format
  of either, and its messages are laid out for it. Such a channel is not
  signed.
- **Ask.** A project's page and a target's have an Ask tab: a question in
  words (which findings were never retested, what changed since the last
  scan) is answered by the installation's own model from that project's
  stored records, with the records it read as links. An answer may name
  only a record that was read; a claim about any other is removed and the
  answer says so. An answer does nothing by itself: a suggestion is a
  button that asks for an ordinary proposal. Needs a configured model, the
  AI level Half or Full for the installation and the project, and
  `ai.models`; an air-gapped installation refuses a hosted model. Tokens
  count toward the month's cap. Each question is a line of the audit log
  and a row of the oversight record, without its words.
- **The AI levels have a role *Answers*,** off at No AI and Less, on at
  Half and Full.

- **A sample project around a practice target.** An install started with
  `docker compose --profile practice up -d` and
  `RS_PRACTICE_TARGET_URL=http://practice:8000` offers a Lead or Admin, on a
  Home that has no project yet, *Create the sample project*: one project,
  active for 30 days, with the practice target (a small application that is
  vulnerable on purpose) in it, ready to scan. It has no Rules of Engagement
  and no ownership proof, and the gate holds it to that one address; no
  target can be added to it, it cannot be edited, no report is generated
  from it, and it is not counted against the license. It is marked *Sample*
  and removed in one click. The practice target publishes no port, sits on
  a network with no route out, and fetches nothing. `GET`, `POST` and
  `DELETE /api/sample`. Off unless configured.
- **A project has a time zone.** New project and Edit details ask for the
  zone the window was agreed in, then a date and a 24-hour time for each
  end, on that zone's clock, and show the same moment in UTC. The project
  shows its window on that clock, the zone named, to every reader.
  `timezone` on `POST` and `PATCH /api/projects` (an IANA name; UTC when
  left out, and for projects made before).
- **Approve and run from New scan.** Whoever may approve a plan can do so
  on the last step of New scan, where the policy does not ask for a second
  person; *Send for someone else to approve* is beside it. A plan that
  changes the target still asks once more.
- **A new organization is made with its first project.** The organization
  field of New project finds a listed one or takes a new name, and one
  button creates both. A new name that is nearly a listed one is asked
  about first.
- **A policy for letters when there is one approver.** Admin → Scan
  configuration → Approval policy has *Letters need a second approver*, on
  by default. Off, the uploader's own approval is taken and recorded as
  such in the audit log. A target's Verification says, before a letter is
  uploaded, when nobody else could approve it.
- **Unsaved changes are asked about.** Leaving a settings page with unsaved
  changes asks first; on a phone, Save and Discard stay at the bottom of
  the screen. A triage note is kept until its decision is saved.
- **A release says what it is made of, and can be checked.** From the
  first released version on, each release comes with a small set of
  files attached to its tag: `RELEASE`, which names the two images by
  the digest the registry holds them under, and four CycloneDX 1.7 lists
  (the API's and the web app's packages, and what each image holds),
  signed together with the vendor's key.
  `deploy/verify-release.sh <directory> <vendor-public-key.pem>` checks
  the set and prints the digests to pull by (`deploy/README.md`).
  `SECURITY.md` now says how a report is handled and how quickly a
  vulnerable component is dealt with; the contact address, the time to
  acknowledge a report and the support period are still to be set by
  AppTerrace. How RiftScope is developed and what it is protected
  against are written in `docs/security/`.

### Deprecated

- **The hosted AI mode's older name** (`ai-mode-older-name` in the register
  of deprecations). `RS_AI_MODE`, a saved setting and the settings API still
  read the name the mode had before this release, and it means the same;
  use `hosted`. Nothing is removed in this release. Under the deprecation
  policy the older name is read for at least 180 days after this release is
  out (`docs/deprecation-policy.md`, `api/app/deprecations.yaml`).

### Changed
- **An engine that hands back a malformed result fails on its own.** Every
  result from Nuclei and ZAP is checked against the engine contract before it
  is used. A result that breaks the contract is reported as that engine
  failing and nothing from it is filed; the rest of the scan goes on.
- **A license the vendor's server signs anew is installed once.** With a
  second signing key of ML-DSA-65, whose signatures differ each time, an
  update check no longer installs the same license again; a license that
  differs in anything else is installed as before.
- **The hosted AI mode is called `hosted`, and model names are data.** The
  mode a hosted model runs under carried its provider's name. It is now
  `hosted`: on Admin → AI settings ("Hosted model"), in the API and in
  `RS_AI_MODE`. The older name `anthropic` is still read everywhere and
  means the same, so an installation that says it runs as before; a
  script that reads the mode from the API now reads `hosted`. Which
  provider the hosted mode asks, the model a fresh installation starts on,
  the models the settings screen suggests, the presets and the list prices
  moved out of the code into one file, `api/app/ai/catalog.yaml`; an
  installation can name a file of its own with `RS_AI_CATALOG_FILE`. The
  settings screen shows the provider's name where it says to whom content
  is sent. Proposals stored before the change keep the older name in the
  database and are shown and counted as hosted. The prices were moved as
  they stood and were not checked against the provider's list.
- **An engine retest runs under the approval a scan runs under.** *Retest
  this check*, *Re-run this check* and the engine's part of a retest round
  send requests to the target, and used to start at one call of anybody
  who may run scans, an API token included, whatever the approval policy
  said. Now a signed-in person's call is the approval, and its audit entry
  says what was approved (the check and its version, the impact classes of
  its requests, who asked and who approved). **An API token's call no
  longer starts a retest**: it is put on record as a request, answers
  `202` and sends nothing until a signed-in person asks for the same; a
  round a token starts waits for a person's *Approve and start*
  (`POST /retest-rounds/{id}/resume`). Where the approval policy asks for a
  second person for every plan, the first person's call is the request and
  somebody else's approves it. A request stands for seven days. A pipeline
  that started retests with a token now needs a person to approve them.
- **A Focus scan is held to its functions where its requests leave.** The
  plan of a Focus scan already left out the checks that choose their own
  addresses. Three things could still take one off its approved functions:
  such a check named in the request ran from the base address, Nuclei and
  ZAP ran over addresses of their own choosing, and nothing but the plan
  stood between a check and any other path. Now the scan's own client
  refuses, and logs, a request to a path that is not one of the functions
  (as written, and with literal `..`, repeated slashes and `;parameters`
  resolved: `/api/users/../admin` is not `/api/users/{id}`; what fills a
  `{placeholder}` is the function's own input, payloads included). A
  sign-in's requests, the signed-in page the target's sign-in settings
  name, and the one request that asks whether a silent target answers again
  are the exceptions. The account check no longer follows links from the
  base address in a Focus scan: it asks the functions' objects only. The named
  checks and both engines are left out of the plan, which says so. This
  changes what a Focus scan with Nuclei or ZAP ticked does: they no longer
  run in it. Over TLS the engines' proxy sees the host an engine connects
  to and not the path it asks, so they could not be held to the functions.
  A scan started with `focus_only: false` is as it was.
- **A Quick scan keeps findings by their CVSS base score.** Quick used to
  keep what a check labelled High or Critical. It now keeps a finding
  whose CVSS base score is 7.0 or more, the score from which CVSS rates a
  finding High; a finding that carries no vector (some results of Nuclei
  and ZAP) is still kept by its label. For the built-in checks whose
  label and vector are written out in the code the two agree, so their
  findings are kept as before. A plan approved before the upgrade runs as
  it was approved. What each profile keeps and which checks each
  intensity runs are now a data file that ships with the release
  (`api/app/scanning/profiles.yaml`).
- **A finding's links to the OWASP testing guide go to v4.2, the version
  the methodology cites.** They went to the guide's "latest" address, which
  is the edition being written: its cases are renumbered and renamed, and
  one linked page had already moved. One case the guide gained after v4.2
  (OAuth weaknesses) has no v4.2 page and is still linked in the edition
  being written. The one resolution guide that carried such a link is
  corrected at the next start, on an installation that already holds it
  too; nothing else of a stored guide is touched.
- **What the images are built from is named exactly.** Every base image in
  the Dockerfiles and every image in the compose files is named by tag and
  by digest (`docker-compose.offline.yml` keeps `postgres:16` by tag, for an
  image loaded from a file). The API image takes its Debian packages from
  one dated snapshot of the archive, upgrades the base image's packages to
  that level, and installs one named version of Chromium (156.0.8078.149,
  from the snapshot of 11 December 2026). pip and npm are no longer in the
  API image: uv installs the environment, and Playwright's driver is
  installed in a build stage and copied in. **If you build your own
  images**: the build now reaches `snapshot.debian.org` in place of
  `deb.debian.org`, and a build host that allows named hosts only needs the
  new name.
- **Newer versions inside the images, after the first image scan.** The web
  image is built on nginx 1.30 (the stable line) in place of 1.27, and
  applies Alpine's package fixes at build. Playwright's driver is 1.63.0 in
  place of 1.49.1, and jadx is 1.5.7 in place of 1.5.1. The nginx
  configuration is unchanged. The scan passes with 28 dated exceptions, all
  in other projects' programs (Nuclei 3.11.1's compiled-in Go modules, and
  guava inside jadx and apktool) whose newest releases do not carry the fix;
  they end on 31 January 2027 (`docs/adr/0020-release-integrity.md`).
- **The signing tools are not in an image built from the repository root.**
  A new `.dockerignore` keeps `api/tools`, the development key, tests, local
  environments and `.env` files out of the images `docker-compose.offline.yml`,
  `docker-compose.coolify.yml` and the release job build. The tools are run
  from a checkout, as `deploy/README.md` describes.
- **The audit log names a person by account id and a pseudonym, not by
  e-mail address.** Entries written from this version on carry
  `actor_id` and `actor_pseudonym` (an HMAC of the address under a key
  derived from `RS_DATA_KEY`), and an empty `actor_email`. The pages show
  the person's current name, looked up by id, or "A deleted account".
  Entries written before keep the address they were written with: an entry
  cannot be changed without breaking the chain. `python -m app.privacy
  pseudonym <address>` gives the pseudonym to search for; the audit page's
  filter by person finds both kinds.
  **When upgrading**: whoever checks the chain outside the installation (a
  SIEM, a script from the installation guide) must add `actor_pseudonym` to
  the hashed fields of the entries that have one; the guide's snippet does
  (*Send the audit log to a SIEM*). Lines forwarded or exported for new
  entries no longer carry an address, so a SIEM rule keyed on `actor_email`
  must move to `actor_id`. The `details` of entries about accounts, sign-in
  and tokens no longer carry `email`; a scheduled scan's
  `standing_approval_by` is now an account id. The audit pack names actors
  the same way.
- **A finding is assigned only to someone who can work on it.** The
  assignee must be able to open the finding's project (its client's rule,
  and its list of members where it is restricted) and cannot be a client
  viewer; before, any active account was taken, and its name then showed
  to another client's people. The dialog offers only those people
  (`GET /api/findings/assignees?project_id=`). An assignment made before
  stays as it is.
- **AI usage counts and the oversight list cover what the asker can
  open.** A developer pinned to one client was given the counts of all
  clients; now each person's figures are over the projects they can open.
- **A backup's files have other names and are encrypted.**
  `database.dump.enc` and `content.tar.gz.enc` replace `database.dump` and
  `content.tar.gz`; a script of your own that copies them by name needs the
  new names. A backup can be restored only where its data key is held
  (`RS_DATA_KEY`, or listed in `RS_DATA_KEY_PREVIOUS`): keep the key apart
  from the backups, and do not lose it. `deploy/backup.sh --plain` writes
  the files as before, and an earlier backup still restores.
  **When upgrading** (no database migration): what is already stored stays
  readable and unencrypted until you encrypt it. Take a backup, then run
  `docker compose exec api python -m app.keys rotate`. It can be stopped
  and run again; the system check counts what is left. Put the database's
  volume and the content volume on encrypted storage and set
  `RS_STORAGE_ENCRYPTED=true`; the system check warns until you have.
  **Going back** to an earlier version: stop the API and the scanner, run
  `docker compose run --rm api python -m app.keys decrypt-evidence --yes`,
  then start the earlier images. An earlier version shows encrypted
  evidence as unreadable characters.
- **The scanner is no longer given the key that signs sessions, and the
  callback listener is given the callback key only.** Outside development
  the listener does not start with `RS_SECRET_KEY` or `RS_DATA_KEY` in its
  environment, or without `RS_OAST_KEY`. A scanner that still holds
  `RS_SECRET_KEY` runs, and its log and the system check say so. The API
  does not start while two of the three keys are the same value.
  **When upgrading** (no database migration): add `RS_DATA_KEY` and
  `RS_WORKER_DB_PASSWORD` to `.env`, each a new random value (`openssl rand
  -hex 32`); `docker compose` does not start without them. With the
  callback listener, also `RS_OAST_KEY` and `RS_CALLBACK_DB_PASSWORD`.
  Start the stack, then run `docker compose exec api python -m app.keys
  rotate`: until it has run, the stored sign-ins of targets are under the
  earlier key, which the scanner no longer holds, and a scan that signs in
  to a target fails. The offline and Coolify stacks, where scans run inside
  the API, need nothing new. A stack of your own that starts
  `python -m app.worker` or `python -m app.oast.listener` gives them the
  keys and accounts as `compose.yaml` now does.
- **The first administrator's password is never written to the log.**
  Without `RS_ADMIN_PASSWORD`, no account is created at the first start;
  `docker compose exec api python -m app.seed first-admin` creates it and
  shows a generated password once on your terminal. An installation that
  already has an administrator is not affected.
- **A password that was made for an account is changed by its owner
  first.** The first administrator's (generated, or from
  `RS_ADMIN_PASSWORD`), one an administrator types when adding a person,
  and one from **Reset password**: at the next sign-in the account can do
  nothing but choose its own, which must be another one. Accounts that
  exist keep working as they are. An API token made before keeps working.
  **When upgrading**: a database migration (0086, one column on `users`;
  `alembic downgrade 0085` takes it out again). A script of your own that
  signs in as a freshly seeded administrator, or as an account it has just
  made through the API, now has to change the password first
  (`POST /api/auth/password`).
- **The API description needs a sign-in.** `/api/docs` and
  `/api/openapi.json` answer 401 to a request without a session or an API
  token.
- **A request a model inside your network declined stays inside.** Where
  the reading seat is a model on your own network and a hosted model does
  the rest, a declined request used to be put to the hosted model. Now it
  is not: a proposal for it is not made and says why, and a design section
  is read by the built-in reader. The one exception is a design document
  where the project's switch lets it be read outside the installation.
- **A hosted model is never sent personal data.** `RS_AI_REDACT_PII=false`
  now leaves personal data in only for a model inside the installation.
- **A proposed scan plan is Active at most.** A model that asks for
  Thorough gets Active, and the proposal says so. Plan a Thorough scan
  yourself, from Run scan.
- **The AI settings take a signed-in person.** `PUT /api/ai/settings`,
  `/settings/level` and `/settings/models` refuse an API token (403).
- **Masking of serialized data.** A masked `Authorization:` or `Cookie:`
  line inside a JSON string now ends at the string's end, and each further
  header in the same string is masked by itself; before, the rest of the
  document's line was dropped with the first. A `Cookie:` header after an
  escaped line break is now masked. An address followed by another quoted
  value is no longer read as an address with credentials. Evidence already
  stored is not rewritten.
- **A finding's categories no longer follow an upgrade by themselves.**
  They were worked out from the mapping tables of the release in use each
  time a finding was shown, so a changed table refiled old findings
  without a trace. A finding now keeps what it was filed under. When a
  release's tables would file some of a project's findings otherwise, the
  Reports panel says how many and offers **Review** and **File again**
  (whoever may release reports, signed in; not an API token); each finding
  that moves gets an audit entry with what it was and what it is. At the
  upgrade, existing findings are filed under the tables of the release
  that runs it, marked as derived at the migration (migration `0085`). A
  finding on a target that is later made an API gets its API-list category
  at the next **File again**, not by itself.
- **A report is not released while a finding in its body has no sign-off or
  no evidence.** Each finding now records what stands behind it (proof on
  record, a description, or nothing) and the person who vouched for it.
  **Confirm** is that sign-off. A draft marks the findings that have none
  and Release refuses it, naming them; confirm each, generate the report
  again and release that version. Drafts generated before this version are
  generated again before release. A finding's Trace and every report say
  who signed it off (docs/guide/using.md, *Signing a finding off*;
  docs/adr/0013-evidence-gate.md).
- **Confirming a finding needs a signed-in person.** `PATCH
  /api/findings/{id}` with `status: confirmed` answers 403 to an API token,
  and 409 for a finding with nothing on record behind it. New:
  `POST /api/findings/{id}/sign-off`, for a finding past open that nobody
  vouched for.
- **An imported finding is a lead until a person confirms it**, and so is a
  finding written by hand with no evidence or through an API token. Leads
  are listed apart and counted in no report. After the upgrade, imported
  findings that are still open leave report bodies until confirmed.
- **A finding from a model's code review is never filed as "high"
  confidence**, so each is a lead for a person to confirm or dismiss. A
  JavaScript library's CVE match is filed at "medium" however its version
  was read.
- **A fix note a model wrote always says so**, in the note itself, with who
  approved it and when; guidance promoted from a model's proposal to the
  resolution library says so at the head of its summary.
- Migration 0084 adds four columns to findings. It reads the sign-off of a
  finding confirmed before the upgrade from the audit log; reports print
  that such a sign-off was read from the log.
- **A project's authorization is on record, in versions.** Activating a
  project records version 1 of its authorization: who signed the Rules of
  Engagement, the window, the targets in scope, what the document permits,
  and the document with its hash. The Activate dialog also takes what the
  document says about hosts out of scope, hours of the day, the signatory's
  title and contact, an emergency contact and data handling (all optional).
  From then on the project's settings stay inside the record: closing the
  window earlier or switching something off is done as before, and opening
  it wider, switching on something the record does not permit, adding a
  target to scope, or changing the document or who signed it needs an
  **amendment** (Settings → Rules of Engagement → Amend…): a note, the
  signatory's written permission as a file, and the terms that change. Each
  amendment is the next version; earlier versions are kept and listed.
  Hosts out of scope are refused by every request of a scan, wherever it
  started; outside the hours of the day nothing is sent. The signed
  document is hashed again when a scan is approved and when it starts, and
  the approval's audit entry names the plan's hash and the version it was
  approved under. Deleting a project keeps its authorization versions and
  their documents (`GET /api/authorizations?deleted=true`, for whoever
  reads the audit log). Reasons and clauses: `docs/adr/0005-authorization-record.md`.

  **When upgrading** (database migration 0078): every active or closed
  project with its Rules of Engagement on file gets version 1 from the
  fields it has, marked as recorded at the upgrade; nothing needs doing for
  scans to go on. Afterwards, on an active project: a target added after
  the upgrade is not tested until an amendment brings it into scope; an
  API client that widened the window or switched a permission on with
  `PATCH /projects/{id}` gets 409 and must record an amendment first; and
  `PUT /projects/{id}/roe` is refused (409) in favour of the amendment.
  `POST /projects/{id}/activate` now takes an optional JSON body.
- **No scan is sent to the installation itself.** `RS_SCAN_DENIED_NETWORKS`
  now defaults to `auto`: the loopback addresses of the process that scans
  and, in a container, the networks it sits on (the database, the scope
  proxy, the other services). No project's switch for private addresses
  opens them. Admin → System check shows the networks in force, and a
  process that scans warns in its log at start when nothing is denied or
  when scans may go through an environment proxy, saying what that removes.
  The sample project's practice target is still scanned.

  **When upgrading**: an installation that set no `RS_SCAN_DENIED_NETWORKS`
  gets `auto`. If you scan lab targets that run on the installation's own
  machine or on its Docker network, set `RS_SCAN_DENIED_NETWORKS=none` (or a
  list of what to deny) for the API and the worker, or those scans are
  refused with "on this installation's list of addresses no scan may reach".
  A value you had set keeps its meaning.
- **Sign-in hosts are part of the authorization on record.** A host a login
  signs in at beside its target (single sign-on, a token's refresh address)
  must be named in the project's record: activation records the ones the
  logins name, an amendment adds or removes one (*Sign-in hosts* in the
  Amend dialog). On an active project, saving a login that names another
  host is refused until the amendment is recorded, and the scan's browser is
  not let through to it. Clauses: `docs/adr/0008-who-receives-traffic.md`.

  **When upgrading** (database migration 0080, no schema change): every
  active project whose logins name a sign-in host gets one more version of
  its record with those hosts added, marked as recorded at the upgrade;
  nothing needs doing for scans to go on.
- **A rate ceiling in the authorization on record.** The Activate dialog and
  an amendment take *Most requests a second*: the number the client's
  document allows. No plan, scan, retest, test login or external engine of
  the project's targets goes above it; a target's own ceiling can be lower
  and not higher. A plan it holds down says so, with the record's version.
  The API server and a separate scan worker now take turns from one clock
  (kept as a lock in the database), so a retest during a scan no longer adds
  its rate to the scan's. An external engine over HTTPS still paces itself,
  at the rate it is told. Clauses: `docs/adr/0007-rate-ceiling.md`.
- **Halt the testing of one project.** A project's page has *Halt testing*
  for anyone who may run a scan: it asks why, ends the project's running
  scans at their next request (they keep what they found) and lets none of
  its targets be scanned, by hand or by schedule, until the halt is lifted.
  Other projects carry on. The page says who halted it, when and why. A Lead
  or an Admin, or the person who halted, lifts it, signed in; scans the halt
  ended are planned again. Both steps are in the audit log. For an API
  client: `POST /api/projects/{id}/halt` with `{"reason": "…"}` (a token may
  call it) and `DELETE /api/projects/{id}/halt` (a token may not). Clauses:
  `docs/adr/0006-project-halt.md`.

  **When upgrading** (database migration 0079): four columns are added to
  `projects`; nothing needs doing.
- **A report is not released while its text draws an auditor's conclusion.**
  Releasing is refused while the text people wrote for a report (a finding's
  title, description, impact, remediation, steps or notes; the executive
  summary, conclusion or limitations; the cover text) has one of the two
  adjectives this product does not write, in English or Bahasa Indonesia: the
  one that says a system meets a standard, and the one that says somebody
  attested to it. The refusal names the word and the place. Reword the text
  ("falls short of what PCI DSS 8.3.6 asks"), generate the report again and
  release that version. Evidence quoted from a target, names, and
  qualifications are not read (`docs/adr/0004-claim-words.md`).
- **The checks of a change can be run without the CI service.**
  `tools/gate.sh quick` and `tools/gate.sh full` run what
  `.github/workflows/ci.yml` runs, on any machine with PostgreSQL, uv, Node
  and pnpm. The benchmark runs a short set on every pull request, and a
  release publishes nothing before the CI workflow and that short set pass
  (`docs/adr/0003-a-gate-run-outside-the-ci-service.md`).
- **Verifying a target marks it ready.** A DNS or file check that passes,
  and a letter's approval, mark the target ready to scan in the same act
  when whoever does it may mark targets ready; a checkbox on the target's
  Verification turns that off. Home's *Needs you* lists targets that are
  verified and not marked ready. The verify and approve endpoints take an
  optional `{"mark_ready": false}`.
- **Coverage is a tab of the scan page,** with its count, instead of a
  panel under the summary.
- **New scan and Generate report choose the only choice:** the one ready
  target, the one project.
- **An Android analysis keeps the names a CVE feed knows each library by**
  (`report.libraries[].names`), so a later feed can be matched without the
  file.
- **Addresses in the request log are masked when read.** A key or token the
  target put in a link is no longer shown in a scan's request list; the
  run's own credentials were already masked when stored.
- **The oversight record lists what left through agent access**: one row per
  tool call, with the token's first characters. The spreadsheet has a new
  last column, "API token".
- **The coverage matrix knows the checks added this week.** The session's
  lifetime and identifiers, tokens that were tampered with, the remember-me
  cookie, the sign-in flow, cache deception, page sizes, storage addresses
  and names that lead nowhere count toward their testing-guide cases; a
  part that runs only where the sign-in offers it (the remember-me box, an
  identity provider) counts only where the run says it ran. A finding that a
  case claims by its words is no longer credited to another case through a
  shared weakness number. The sign-in tests and the API access tests say
  which of their parts ran, so a case whose part never ran (no code step, no
  registration function) reads as not tested rather than partly tested.
- **The two SARIF files name a finding the same way.** The findings' own
  export (`/findings.sarif`) and the report's SARIF give a finding the same
  rule (its CWE and the title its check gave it) and the same fingerprint
  under the same key, so a dashboard that reads both does not count one
  finding twice. A rule id of the findings' export changes from
  `<check>/<CWE>` to `<CWE>/<title>`; the check is in the result's
  properties. A title a person gives a finding does not move it to another
  rule.
- **A Full scan crawls unless you switch the crawl off**, and draws its pages
  in a browser where one is installed. Started with nothing chosen, a Full
  scan used to check the base address alone: on a test application that was
  1 known weakness of 15 found, against 6 with the crawl. A Quick scan and a
  Focus scan do not crawl unless asked to, and a Quick scan's plan says so.
  `RS_SCAN_FULL_CRAWLS=false` keeps a Full scan to one page as before. A
  schedule, a preset and a pentest's rounds say what they do themselves and
  are unchanged.
- **A Quick scan no longer sends what it would throw away.** The checks none
  of whose findings is rated above Medium (HTTP methods, the Host header,
  the other scheme, open redirects, directory listings) are left out of its
  plan, which names them; ask for one by name and it runs. A script
  injection the scan's browser confirmed is now rated High, as the same
  weakness is where a page's own script writes it, so a Quick scan keeps it.
- **A scan does not go on as nobody.** A session that is lost and cannot be
  made again — credentials pasted for the target that it no longer takes, or
  a login repeated as often as a run repeats one — ends the asking: what was
  found is kept, the checks not reached say why, and the result is partial.
  Before, the scan went on signed out and could end "completed". A token
  that says it has expired fails the sign-in before anything is tested; one
  that expires mid-scan ends it then. Where the target has a logged-in
  check, it is asked again every 250 requests. A plan for a target whose
  pasted credentials have no logged-in check says so in capitals.
- **A fixed finding stays fixed.** Whether a finding is current is decided
  by the newest scan that could have seen it, not by the newest scan: a full
  scan that no longer saw it, followed by a Quick scan or a round of input
  tests, used to bring it back as current in every list and report.
- **The switches that widen a project's scope are a person's to turn on.**
  Private addresses, the metadata address, port scans, proof of impact,
  filters in scope, a model's requests and a design document to a model can
  no longer be switched on with an API token (switching one off still can).
- **Ownership is asked about again at approval.** A target verified by a DNS
  record or a challenge file has that proof asked for again before a scan of
  it is approved; where it is gone, the approval is refused and the plan
  waits. A target verified by a signed letter is unchanged.
- **A Focus scan stays on its functions.** The base address, its forms and
  links, guessed sign-in pages and the checks that ask addresses of their
  own choosing are no longer part of it (send `focus_only: false` to look
  around as before). Each function is asked once first: one that is not
  there is left out and named in the result, where before it was tested like
  any other and findings were filed on its error page. A Focus plan that
  names no approved function of the target is refused and says which ids it
  could not use.
- **One finding where the same thing is true of many addresses.** A wildcard
  CORS header, a page a cache may keep, a cookie's flags: a scan files one
  finding, at the shortest address, and lists the others on it. Findings an
  earlier scan filed one an address are closed where nobody had touched
  them, each saying which finding now stands for its address. An alert of
  ZAP that only repeats what a built-in check of the same scan filed is not
  filed a second time.
- **The triage agent's doubt asks for a second look and dismisses nothing.**
  A model that calls a finding a false positive has proposed that it be
  checked again; approving that notes the doubt on the finding and changes
  neither its state nor its rating. Marking a finding a false positive is a
  person's own act.
- The request log of a scan is written a few rows at a time (a second
  behind the scan at most, and whatever is held as each stage ends, so that a
  worker killed mid-run keeps its finished stages' requests) in place of one
  commit a request, and the log of
  a scan that ended more than 180 days ago is removed
  (`RS_SCAN_REQUEST_LOG_DAYS`; `0` keeps it). What a finding keeps as proof
  is not part of the log and stays.
- ZAP's spider no longer follows links named for what asking for them does
  (`/cart/add`, `?delete=1`), which the built-in crawl always left alone. A
  Nuclei template that writes another site's name into its `Host` header is
  held back as a template for another host.
- The "Signed-in user" recipe of *Attack as* runs Thorough's checks at four
  requests a second, not eight: at eight a sign-in in the scan's browser was
  seen to fail.
- A report's method paragraph says only what its scans and findings show:
  how many findings a person confirmed, which engines ran, whether a model
  drafted anything. It no longer states that "a human reviewer … confirmed
  each finding" whatever happened.
- **A report is the testing firm's, and a draft until it is released.**
  Reports and letters no longer carry RiftScope as their author, letterhead
  or signature: they carry the firm's name, logo, contact line,
  confidentiality marking, cover text and signatories, set in **Admin →
  Report identity** (the name falls back to the license's), and one line
  "Produced with RiftScope". A generated report is now a **draft**: its PDF
  and Word pages are marked Draft and client viewers neither see nor download
  it until a person releases it (never an API token; `reports:release`,
  held by Admin, Lead and Tester). Reports that existed before this version
  count as released. Generating a report again makes the next **version**,
  which says what it replaces. An administrator may require that another
  person than the generator releases; off by default.
- **The closure letter says what it is.** While findings remain open it is
  headed "Status letter" and says it is not a closure; it is a "Closure
  letter" only when none is open. It counts what is open, fixed and
  verified, and accepted, and says "non-destructive" only where no scan
  changed a target.
- **Who accepted a risk.** Reports and letters name the account that accepted
  a risk and its role. "By the client" is said only where the acceptance was
  recorded as made on behalf of a named person of the client's — a new,
  optional field when accepting a risk — and then that name is quoted.
- **A role is no longer read from a section heading.** A function of a
  Markdown, Word or PDF description takes its role from its own line, or
  from a line of its own block that says who may call it ("Role: admin",
  "Requires a signed-in user"). Every function under a heading such as
  "Administration" used to be read as the administrator's, which filed High
  findings on functions an application serves to anyone on purpose. A
  catalog built before the upgrade keeps the roles it has: upload the
  description again, or correct them in the catalog.
- A path variable of a Postman collection (`:id`) is stored as `{id}`, the
  one form a scan fills in. A multipart form's parts are fields of their own
  kind where they used to be one field called `body`.
- The paths of a browser's recording are stored relative to the target's
  base URL, like every other description's: for a target registered under a
  path (`https://host/shop`), a recorded `/shop/api/items` is the function
  `/api/items`, and no longer asked at `/shop/shop/api/items`.
- Reading a description has a time limit of twenty seconds; past it the
  upload is refused with a message that says so. A large YAML description is
  read much faster as JSON. A YAML description of more than about 100,000
  values is no longer refused as if it used merge keys.
- Upgrading: a migration adds the columns and the table the descriptions
  and callbacks below need; nothing stored is rewritten. To use callbacks by
  DNS, give the api, the worker and the callback service `RS_OAST_DNS_ZONE`
  and `RS_OAST_DNS_ANSWER`, and publish the callback service's DNS port
  (`deploy/README.md`, "Callback listener").
- The model for reading findings is now the **reading** seat (Admin → AI
  settings → *A model for each kind of work*); `RS_AI_BULK_MODEL` still
  works. Triage of a finding rated High or Critical, or of an unconfirmed
  one, is now answered by the run seat's model — the planning model where
  the run seat is empty — and no longer by the smaller one.
- **The Coverage tab and a report's coverage section say less, and it is
  true.** Every test case was held against what a scan does. Eleven cases
  that read "tested, nothing found" for a test that asks a small part of
  them now read "partly tested" (HTTP methods, session fixation, the Host
  header, template injection, unexpected file types, client-side redirects,
  the server's banner, cookie attributes, error handling). Four cases are
  tested in full. A case no longer counts as tested because a class ran when
  the part of it that asks the case's question did not: with no one-time
  code, no reset form, no bearer token or no second account, the cases that
  rest on them say "not tested" and what a scan would need. The cases only
  ZAP's attack reaches no longer count when ZAP only read. An API with no
  GraphQL endpoint is no longer "partly tested" for resource consumption.
- **Coverage shows work that was done and not shown.** Eighteen cases name
  what tests them now: administration interfaces, role definitions,
  privilege escalation, a password set for another account, a token with no
  expiry or a weak signature, integrity checks, process timing, a page's own
  script (where the scan opened pages in a browser), and the seven cases
  ZAP's attack reaches. Requests a model wrote and the rules of a design
  document count for the cases they asked about.
- **What is left to a person** was rewritten where it said a scan does not
  do something it does, in English and Bahasa Indonesia.
- A finding of ZAP or Nuclei that names a weakness and no OWASP category is
  filed under the category of its weakness, as a built-in check's is.
- **A function keeps the role its specification gives it** in a Focus scan,
  where the other methods of its path are for someone else: a `POST` marked
  for `admin` beside a `GET` for every account used to read as for every
  account.

### Added
- **A lower account is sent the function that changes an account's role.**
  The same weakness by another door: an application that checks who may
  make an account, and not who may change one. Where the approved functions
  include one that changes an account (`PUT /users/{id}/role`,
  `PATCH /users/{id}`, `/user/ubah/{id}`), the highest-ranked account makes
  one more account with a low role, each lower account sends that function
  the highest account's role for it — a `PATCH` also where its
  specification offers no role — and the highest-ranked account reads it
  again. New finding: *API function lets a lower account raise an account's
  role* (CWE-269, 8.8), with advice in English and Bahasa Indonesia and a
  retest of its own. **Only an account the run made is changed**, and it is
  removed again; no account that was there before is sent to such a
  function. The test now takes up to 50 requests a collection (it was 30),
  and the plan names the functions it sends.
- **The test of a higher account's functions no longer stops at a body the
  target refuses.** Run against Gitea, it asked nothing: the body a scan
  makes fills every field of the specification, and Gitea refused it. Such
  a body is now sent once more with the required fields and the account's
  name, address and password alone; a yes or no named for the password
  (`must_change_password`) is no longer sent the password — which also
  mends the registration test; a role shown as `is_admin` and taken as
  `admin` is one field; and a `PATCH` is sent the fields it requires. On
  Gitea the test now asks every step, is refused each time, files nothing
  and leaves no account.
- **A design rule on a function that makes is asked.** A rule of the
  approved design that says who may call a function that makes one ("only
  Superadmin may add users") used to read "not tested: its function
  writes". With both keys of *API access control* the account of the rule's
  role now makes one, the accounts ranked below it are sent the function,
  and the rule reads *broken* or *held* in the design's results. A finding
  quotes the rule, at High confidence. A function the catalog marks for no
  role is sent where such a rule names it.
- **A lower account is sent a higher account's functions that make and
  remove accounts.** A pentest found an ordinary account that could make a
  superadmin and remove other superadmins; no scan sent that. Now, in a
  Focus scan with both keys of *API access control* and two accounts of
  different rank, a function that makes accounts — or one the catalog marks
  for an administrative role — whose collection can also be removed from
  and read back is sent: first by the highest-ranked account, then by up to
  two lower accounts asking for its role, each read back as the
  highest-ranked account; for a collection of accounts the lowest account,
  and then a call with no session, are sent the function that removes. The
  role is read from the target's own accounts, or from the specification's
  choices. **Accounts are made on the target**, one of them with the highest
  account's role, and each is removed again; one that could not be removed
  stays, and the run and the finding name it in capitals. The plan says so
  before anyone approves it. New findings: a lower account that makes an
  account with a higher role (CWE-269, 8.8), takes a function for a higher
  role or makes accounts (CWE-862), or removes an account — with or without
  a session (CWE-862, CWE-306). Each has advice in English and Bahasa
  Indonesia, counts toward WSTG-IDNT-03, ATHZ-02, ATHZ-03 and API5:2023, and
  is retested with its collection's functions.
- **Cross-domain policy files are read.** A scan asks for crossdomain.xml
  and clientaccesspolicy.xml with the site's other well-known files, and
  reports a policy that lets any domain read the site's answers.
- **Resume a scan that broke off.** A scan that failed, was stopped or was
  halted has a *Resume* button: it plans the checks that did not run to their
  end, and leaves out those that did (what they found was kept). The plan
  waits for approval like any other.
- **The audit log goes to your SIEM as it grows.** Name a collector's HTTP
  input (`RS_AUDIT_FORWARD_URL`, its key in `RS_AUDIT_FORWARD_AUTHORIZATION`)
  and the new entries are pushed to it once a minute, as the lines of the
  export with their hashes; an entry is sent again until the collector takes
  it. The system check says how it stands. The install guide shows how the
  collector checks the chain.
- **Who read what is in the audit log**: a finding opened, its proof or an
  attached file read, findings exported as SARIF (once an hour per person and
  thing read), and every download of a report, with its version and whether
  it was a draft. A finding's history still shows only what changed.
- **More ways for a scan to sign in.** A target's login, and each further
  account's, may now carry a **client certificate** (mutual TLS), a **signing
  rule** that signs every request (an HMAC over parts you choose, from a
  fixed menu), and a **refresh address** that renews a token before the scan
  signs in again. Two methods are new: **HTTP Digest** and a client
  certificate alone. Every new secret is stored encrypted, never returned,
  masked wherever the others are, and makes a waiting plan stale when it
  changes. Nuclei and ZAP are not started against a target with a client
  certificate, and run without a signature or a Digest answer; the plan and
  the result say so. NTLM, Kerberos, passkeys, a CAPTCHA and a proxy per
  target are not built.
- **A sign-in that needs a person.** A login whose code is sent by SMS or
  e-mail can say that a person types it. The scan then waits at the sign-in,
  its page shows **Sign-in code**, and someone who may run scans types the
  code there (an API token cannot). A code the target turns down is asked for
  again, and the page says so: three codes in all. The wait is ten minutes
  unless `RS_SIGN_IN_CODE_WAIT_SECONDS` says otherwise; a Stop, the kill
  switch and the scan's time limit end it sooner. The code is never logged or
  kept.
- **EPSS beside the known-exploited mark.** A finding that names a CVE shows
  FIRST's EPSS score of it, its percentile and the day it was made: on the
  finding (the API's `epss`, the Rating panel) and among the finding's facts
  in the technical report, in English and Indonesian. The scores come with
  the `cve-db` package (its `exploitation.jsonl` and `sources.json`, written
  by the Update Server's vulnerability feed); without them a finding reads
  "Not known", and a score more than 30 days old says how old it is. EPSS
  changes neither severity nor priority. A `cve-db` release may now carry
  exploitation data without CVE records; CISA's catalogue in it is the
  known-exploited mark for every CVE it lists.
- **Libraries read from source maps.** The check for known-vulnerable
  JavaScript libraries also reads the source map of a script it already
  fetched, when the target serves it: the banners in the original text the
  map carries, and the versions pnpm and Yarn write into a package's path. A
  library bundled into the application's own file is found that way, filed
  under that script, and matched against the built-in list and the CVE feed.
- **A product catalogue.** How a server, language, framework, CMS or script
  library and its version are recognised (a header and a pattern, a cookie, a
  path, a text in the page, a script's name, a banner) is now data:
  `api/app/scanning/products.yaml` is the built-in table, and a `web-rules`
  release that carries a `ProductCatalog` replaces it. The script check takes
  its library table from it; the banner check reads the headers it names and
  matches the versions a header or a page's generator gives (an ASP.NET
  version, a WordPress generator) against the CVE feed; the run's notes list
  the products the target's base page shows. Installing a catalogue needs a
  RiftScope that reads the kind: an older one refuses the `web-rules` release.

- **A second factor for your own sign-in.** An account with a password can
  add a code from an authenticator app (account menu → *Second factor*):
  the password alone then gives no session, the code is asked next, and ten
  single-use recovery codes stand in for a lost phone. A code is taken once.
  Wrong codes count towards the same lock as wrong passwords. An account
  that has one is asked for its code after single sign-on too. Turning it
  off takes the password and a code; an administrator resets someone
  else's from *Admin → Users*, which a new password does not do.
  `RS_REQUIRE_SECOND_FACTOR=true` makes every account with a password set
  one up before anything else; its API tokens keep working, and a new one
  waits.
- **Roles from the identity provider's groups.** *Admin → Sign-in* maps
  groups (the `groups` claim, or a name you give) to roles, and a client
  viewer's or developer's group to its organization. At each sign-in through
  the provider the role follows the groups; a person in none of them is
  refused, and the last administrator keeps the role.
- **SAML 2.0 sign-in** beside OpenID Connect (`RS_SAML_*`, deploy/README.md,
  *Sign-in*). RiftScope asks the provider and takes its signed answer only:
  the signature against the configured certificate, the audience, the
  answer address, the times, the request this browser made, and each answer
  once. It needs RiftScope on https.
- **Three more things a scan reports**, each read-only: a session token that
  says it is good for more than a day; a session token kept in the page's
  storage, where any script reads it; a page that is refused to another
  account for a GET and answered 200 for a HEAD (a lead: the rule may guard
  one method alone).
- **The audit log can be taken whole.** `GET /api/audit/export` hands over
  the log as it is stored, one JSON object a line with each entry's hashes,
  in lots of 5,000 (`after=` the last id held): for a SIEM or an archive,
  where the chain can be checked without asking this installation. Asking
  for it is itself written to the log.
- `tools/benchmark/defaults.py` measures what a scan finds as most people
  start one — Quick, Full and each *Attack as* recipe, none with the
  destructive authorization — and writes `docs/benchmark/defaults.md`.
- `tools/benchmark/challenges_run.py` runs RiftScope against the public set
  of 104 web challenges that products testing with a model publish scores
  on, read-only, with both keys and with a model writing requests, each mode
  apart, and writes `docs/benchmark/challenges.md`. RiftScope does not
  capture flags, so a challenge counts as **solved** only where its flag is
  in evidence RiftScope kept, and **weakness found** apart, where an
  established finding of the challenge's tagged class stands at the
  weakness's place; the two are never added. A run is stored after each
  challenge and goes on where it stopped. Only a sample of five has been run
  so far: it is not the figure. `compare.py` takes the model to compare by
  name and its address (`--model`, `--endpoint`), and the benchmark's README
  says how to run it with a model on the operator's own GPU.
- **OWASP Top 10:2025 beside 2021.** A finding shows its category of both
  lists (the 2025 one from its weakness, by OWASP's own mapping), and of the
  API Security Top 10 on a target that is an API. The technical report has a
  table of findings by category, in English and Bahasa Indonesia; a project
  chooses the edition (Settings → Frameworks). A new project counts by 2025;
  a project that was there before keeps 2021 until you change it.
- **OWASP ASVS 5.0** as a framework beside 4.0.3. A new project starts with
  5.0; an existing one keeps 4.0.3 until you change it, and can hold both.
- **Peraturan BSSN 4/2021** (security of government electronic systems) as a
  framework: the thirteen security functions of its standard for web
  applications, and the periodic security test of Pasal 25. The mapping was
  made by reading the regulation and has not been read by anyone who
  administers it.
- **A finding you can work on.** *Edit* on a finding changes the text of one
  a person wrote (title, description, evidence, CWE, CVE, OWASP category,
  address, parameter, severity). To any finding, an engine's too, you add
  steps to reproduce, the impact, a remediation of your own (reports print it
  in place of the generated advice and say a tester wrote it), references,
  and the testing-guide case it belongs to; an engine's finding also takes a
  title of your own, and keeps the engine's title, evidence and proof beside
  it. Every change is in the finding's history and the audit log with what
  each field was and became. A Lead or an Admin, signed in, removes a finding
  a person wrote, with a reason; an engine's finding is marked false positive
  as before, never removed. New permission `findings:delete` (Lead, Admin).
- **Attachments.** Attach PNG or JPEG pictures, PDFs, text files and HAR
  recordings to a finding (15 MB a file, 20 a finding), each with a caption.
  The technical report prints pictures under the finding as evidence figures
  and lists other files by name and SHA-256. A client viewer reads the
  attachments of the findings they may read.
- **A CVSS 3.1 calculator.** *Rating → CVSS 3.1 by a tester* builds a base
  vector; the server scores it by the specification's equations and rounding.
  The score is kept beside the engine's own and printed in reports. The
  finding's severity stays its CVSS 4.0 rating.
- **Import from Burp Suite, ZAP, Nuclei and Nessus.** *Import* on a target's
  findings takes a Burp issues export (XML), a ZAP report (JSON or XML),
  Nuclei JSON lines or a `.nessus` file, and says what became of every
  result: imported, already known, on another host, or refused and why. A
  result on a host that is not the target's is not imported. One the target
  already has, at the same address for the same parameter and weakness, is
  not added again: the finding notes that the tool reported it too. An
  imported finding says which tool it came from and who imported it, counts
  as a tester's own entry, and keeps Burp's request and answer as its proof,
  masked like the engine's. Nothing is sent to the target.
- **What a person writes for a report.** A project's executive summary,
  conclusion and limitations can be written by a person, per report
  language, and are kept with the project; a report prints each under the
  name of whoever saved it, and otherwise reads as before. The technical
  report always has a limitations section — the person's text, then what the
  scans' own records say was not tested — and gains a statement of what was
  covered for each target, a list of the project's testers with their
  qualifications, and a timeline of activity from the audit log. The AI
  reporter's approved draft can be taken as the start of an executive
  summary; nothing a model wrote is in a report until a person saves it.
- **SysReptor export.** A technical report can be generated as a JSON file
  that SysReptor's own client imports (`cat file | reptor finding`), for a
  team that writes its report there.
- **An API's description is read properly.** An OpenAPI document's `servers`
  (and Swagger 2's `basePath`) are applied: a function is asked where the
  description says it is, relative to the target's base URL, and a base path
  the target's own address already ends in is not said twice. A host in a
  description is never taken; one that is not the target's is said in a
  warning. A Markdown, Word or PDF description is read for endpoints written
  as headings (`### GET /users/{id}`), for the names of query parameters
  (`?q=apple`, with `apple` kept as the example), for `:id` and `<id>` (both
  become `{id}`) and for full addresses (the path is kept). It can state a
  request body: a table of fields or a JSON example under the endpoint. What
  a file is, is told by what it holds, so YAML pasted under the form's
  default name is read. The upload's answer and the catalog show the
  warnings and, for a description past 1,000 functions, how many were kept
  and dropped.
- **More kinds of description.** A SOAP service's **WSDL** (each operation a
  function, sent by POST with its SOAPAction and an envelope template whose
  leaf elements are its fields), a **GraphQL schema** file (kept with the
  target; once you approve it, the GraphQL check works from it where the
  endpoint keeps its schema to itself — the same number of fields asked, a
  mutation only when a plan lists it by name), and a gRPC **`.proto`** file
  (its methods are listed and marked *Not sent*: the engine speaks HTTP/1.1
  only, and testing them is a person's). A multipart form keeps its parts as
  fields and an XML body is kept as a template; each function records the
  security scheme its description asks for.
- **Callbacks by DNS.** With a zone delegated to the callback listener
  (`RS_OAST_DNS_ZONE`, `RS_OAST_DNS_ANSWER`), `python -m app.oast` also
  answers DNS for it, a probe hands the target a name of its own under the
  zone, and a lookup of that name is a callback: a server that resolves the
  name and is kept from connecting out is now seen. A lookup alone is filed
  as a lead (low confidence), a request as the finding it always was.
- **A callback that comes after the scan is no longer lost.** What each
  callback address was for is kept as long as callbacks are (seven days). A
  callback that arrives after its scan has ended is filed within a minute at
  the place the address was handed over — or raises the lead already there —
  with evidence that says it came late, when, and from what address.
- **More tests of tokens, sessions and sign-in.** With both keys, a Focus
  scan whose session is a signed token (a JSON Web Token) now sends that
  token signed in the ways a backend should refuse: with the target's own
  published public key as a shared secret (algorithm confusion), with a `kid`
  that names an empty file, with a key the token carries, with a key address
  at the callback listener — and, where one is taken, once saying it has
  expired and once saying it is another of the target's accounts. A changed
  header that switches the signature check off, and an HMAC secret that is
  empty, are reported as such. The session
  check now says where an earlier session stands unnoticed beside a new one,
  reads how the identifiers of its own sessions are made, reads the cookie a
  "remember me" box leaves, and reads the authorization request of a browser
  sign-in for a missing `state`, the implicit flow and a missing code
  challenge; with both keys it asks an authorization endpoint of the target's
  own once more with another return address. A target's **Scan settings**
  take a wait for an **idle session**: one is left alone from the start of a
  scan and asked at its end, without the scan waiting for it. The access
  matrix asks a few pages of an account under a name a cache would keep, and
  then as nobody (web cache deception). A scan that renders loads a page
  that forbids no framing inside a frame of another origin, and says whether
  its browser drew it. Each has its own advice in reports, in English and
  Indonesian. `docs/scan-flow.md`, sections 8, 9 and 10, says what each sends.
- **Tests of what an application does with input and what it serves.** A
  scan now measures whether a list has a ceiling on its page size and whether
  a GraphQL endpoint limits depth and aliases — one request each, nothing
  repeated — and reads what a page hands out for serialized objects (Java,
  PHP, Python, an ASP.NET ViewState without a MAC), for the addresses of
  cloud storage, and for names of the target's own domain that no longer
  resolve. Where it renders pages, its browser says whether a page's script
  lets its address set a property of every object (prototype pollution).
  With both keys, a scan that attacks also tests the bodies of requests that
  write: template injection and path traversal in their fields, an external
  entity in an XML body or in an uploaded SVG or XML file, a prototype member
  in a JSON body, and uploads a page's script sends. An upload that is taken
  and not found served again is now reported as a lead. The plan counts
  every request and says what stays on the target.
- **A target's own AI feature.** A function of the Function Catalog can be
  marked **Takes a prompt**. A scan with both keys sends it three fixed
  instructions that ask for a made-up word and nothing else, and reports
  whether one was followed — as a finding where it was hidden in a document
  the feature was asked to summarize.
- The request a page's script makes when its form is submitted is not sent
  where its address is named for what it does (`/cart/add`, `?delete=1`),
  as a form's own address already was not.
- A Thorough scan sends more than before: it also asks beneath the
  directories that answered, and — when it crawls — reads further and looks
  for copies of files and for parameter names. Its plan says so and counts
  it.

### Added
- **A scan sees more of an application.** Scan configuration sets the
  crawl's pages and depth for Passive, Active and Thorough apart (Thorough:
  100 pages, three links deep); an installation that set the one pair keeps
  it for all three. An Active or Thorough crawl fills in a search or a
  filter sent by GET once and reads what it answers — never a sign-in, a
  form that sends a message, one named for what it does, or one sent by
  POST. The scan's browser scrolls a list that loads on and reads a frame
  of the site where it stands. At Thorough, discovery goes one level
  beneath the directories that answered, asks for the copies an editor or a
  deploy leaves beside the files read, and asks pages that take parameters
  about a list of common names, which administrators can add to under Probe
  lists. A form whose fields have no names is now tested: the browser knows
  each field by its id, label, placeholder or place. A function that writes
  to an object (`PUT /orders/{id}`) is tested on an object of the scan's own
  account, which is then put back as it was read.
- **Every finding can be retested, and every retest is on record.** The
  engine now also retests a finding of a check that asks as an account (it
  signs in the accounts the finding names and asks what the finding was
  filed for; an account that can no longer sign in makes the retest
  inconclusive, and it says which), and a passive ZAP alert that one of the
  built-in checks covers (headers, cookies, CORS, banners), judged by that
  check without ZAP. A finding of a class that changes the target gets
  *Plan a retest*: a plan of that class alone, aimed at where the finding
  was found, approved like any plan and made only where the project has
  destructive testing granted; its scan closes or reopens the finding when
  it ends. A recorded flow's finding, one of the tests of the target's own
  sign-in, one in a body a page's script sends and a GraphQL mutation get no
  plan, and say why. *Record retest* keeps a retest a person did by hand,
  for any finding: the outcome, what was done and up to five files as its
  evidence (attached to the finding, marked as the retest's); it moves the
  finding as a person may, and only a person records one, never an API
  token. Every retest is listed under the finding's History.
- **Retest rounds.** A project's *Retests* tab starts a round of the
  findings whose fix is claimed (of every target or one), of a report's
  findings still open, or of findings chosen by hand: the engine retests
  what it can one after the other, each finding that needs a plan gets one,
  which waits for approval, and what only a person can retest is listed as
  theirs. Each finding shows waiting, running, fixed, still there,
  could not tell, needs a plan or needs a person. `GET
  /api/retest-rounds/{id}` holds what a report of a round needs, and a
  report's JSON export carries the project's rounds under `retest_rounds`.
- **The application's design document.** A target takes its design document
  (an FSD): PDF, Word, Markdown or text. RiftScope reads it into rules — who
  may do what, whose an object is, what a field may hold — each with the
  sentence it came from, and drops any rule whose sentence is not in the
  document. You approve what was read on the target's new **Design** tab and
  say which account stands for which role. From then on the scans ask the
  rules about access directly (a rule that is not held is a finding that
  quotes it), try the places a rule names first, and the tab says how every
  rule stands: held, not held, not tested and why. The Function Catalog can
  be filled in from the rules, and a design brief says what to try first.
  The document goes to a model outside your installation only where the
  project's new switch allows it; with no model, the built-in reader lists
  the sentences that hold a rule.
- **A model for each kind of work.** Admin → AI settings has three seats: a
  planning model (it plans a round and defines the attack), a run model
  (inside a scan) and a reading model (documents and findings). An empty
  seat uses the planning model, so one model works as before. A role can be
  moved to another seat. Where a model declines a request, the next seat up
  is asked once.
- **AI spend in money.** Each model has a price you can change; the month is
  shown in US dollars by seat and can be capped in dollars beside the cap in
  tokens. A model with no price is named.
- **A model that writes requests**, off by default. In a round of a pentest
  that asks for it — the family *Requests a model writes* — a model is shown
  the places earlier rounds found and writes requests for them. The engine
  checks each against its rules before it is sent, sends it through the
  scan, and code decides what the answer showed: nothing a model says is a
  finding. It needs the project's new switch (*A model may write requests*,
  for projects whose Rules of Engagement allow it), the Full AI level, and a
  person who approves the round. Without the destructive authorization it
  may only look and compare accounts; it never sends DELETE or names another
  host. Parts of the target's answers are shown to the model, masked. Every
  step is kept, and an administrator can read it.
- **How many places were tested.** A scan now keeps what became of every
  place it knew a value can be put in: tested, or not and why (past the
  number one check is tried at, under an excluded path, in need of both
  keys, not reached). The Pentest panel says "31 places (26 tested)", and a
  report's method says how many were known, tested and not.
- **Known to be exploited.** A finding for a CVE the imported feed marks as
  exploited in the wild says so, and its proposed priority is one step
  higher. A priority you chose stays.
- **The likelier places first.** Where a scan has more places than a test is
  tried at, it starts with those whose name suggests the test (`returnUrl`
  for a redirect, `file` for a path, an `id` for a quote), and leaves for
  last those where a first value changed nothing.
- **An application drawn in the browser is read past its first views.** The
  scan's browser opens up to forty of its views (it stopped after about
  nine), and a view's own parameter (`#/search?q=`) is tested for a script
  that runs — DOM-based cross-site scripting the server never sees.
- **A write taken from someone who is not signed in.** With state-changing
  tests allowed, an object an API serves is sent back as it was read, with
  no session, where its address says it takes PUT or PATCH. Where that is
  taken, a marker in one text proves it and is taken out again.
- **A password in a script.** A name that ends in "password" given a value
  in a script the site serves is reported, masked, for a person to check.
- **A form field that asks for a web address** (a profile picture's link, a
  webhook) is given the callback listener's address by the input tests,
  where the listener runs: a server that goes and gets it is reported.
- **A reflected script ZAP reports is checked again**, as its pauses are:
  the request is sent once more by the scan's own client, with a marker in
  place of the script. Where the characters that end a context do not come
  back as they were sent, the finding is not filed and the run names it.
- **A redirect behind a link.** A link that sends the visitor on is now
  asked whether its parameter decides where — also when only addresses that
  hold an allowed one are let through.
- **New scan asks who attacks.** *Attack as* — Outsider, Signed-in user, Two
  users, API with its description — fills the form as a preset does and
  shows what will run in counts and what the target still lacks for it: its
  sign-in, a second account, approved functions. None of them switches on
  state-changing tests; that stays your own choice.
- **The engagement is on the target's Pentest panel**: its state, rounds and
  requests used of the limits, whether state-changing tests are allowed,
  its last day, and why it paused. Limits are set in a dialog and approved
  there by a Lead or an Admin. One line under it counts the places, facts
  and next steps the rounds have come to (`GET /api/pentests/{id}/knows`)
  and opens to the kinds, the steps with what each would need, and how
  often a round asked for an order of its tests and who answered.
- **The technical report says more than a list** (PDF, HTML and Word, English
  and Indonesian). *Attack paths*: the findings one test led to from what
  an earlier one had learned, each with what led there. *To see it again*:
  under a finding's kept request and answer, the same requests as numbered
  commands, masked as the proof is. And a lead rated High or Critical is
  now described as a finding is, marked *Unconfirmed*, in place of one line
  of a table — still counted in no figure, risk rating or compliance table;
  the executive report says how many there are.
- **At the Half and Full AI levels, a model may choose where a scan begins**
  (`GET /api/ai/decisions?scan_id=`). A scan tests a bounded number of
  places, in the order it found them. Now the places a fact of the run
  points at come first, and — at Half for the classes that need both keys,
  at Full for the read-only tests too — a model may be asked for the order.
  It is shown the candidate moves by number, with the kind of place and its
  name, and the run's facts: no value, no body, no answer of the target. It
  answers with numbers. It cannot add a test, take one away, name an
  address or write a value, and it sends nothing; where it does not answer,
  the scan's own order stands. Each decision is kept with what the model was
  shown and what it answered, and its tokens count toward the month's cap.
  At No AI and Less nothing changes. A report's method paragraph says so
  where it happened. Upgrading adds one table (`ai_decisions`).
- **An engagement: the limits of a pentest, approved once**
  (`GET`/`PUT /api/pentests/{id}/engagement`, `POST …/approve`,
  `POST …/cancel`). A pentest's rounds were each approved by a person. An
  engagement states how far one pentest may go — the most rounds, the most
  requests in all, whether a round may carry both keys, which families, how
  much AI, whether a proven Critical finding stops it, its last day — and a
  person who may approve rounds approves that once, in person (an API token
  cannot). Inside it the next round is designed and started by the system,
  each still an ordinary scan: the gate, the license, the destructive grant
  and the approval policy are asked again for every one. A round that needs
  anything outside the limits pauses the engagement and says why; so does a
  target whose name resolves to other addresses than when it was approved.
  Stating the limits anew clears the approval. With no model set, the
  built-in round designer runs it. Upgrading adds one table (`engagements`)
  and a column to `scans`.
- **What a scan learns about a target is kept** (`GET /api/targets/{id}/facts`):
  a technology a response named, the database an error named, a filter in
  front, where a value is written back or run, an address a script named
  that answered, where a credential stands (its kind and its place, never
  its value). Each with the scan that first saw it and the one that saw it
  last. Upgrading adds one table (`target_facts`) and a column to `scans`.
- **One result starts the next test.** A table of rules in code says what a
  fact makes due: a database's complaint at a place starts the SQL-injection
  class *at that place*; a value that was run starts the command class
  there; the calls the browser saw are asked as the other accounts. Where
  the scan holds the keys and its plan has the class, the step is taken in
  the same scan, against the same request budget, and the finding says what
  led to it. Otherwise it is listed with what it would need
  (`GET /api/scans/{id}/next-steps`): both keys, a class the plan left out,
  a second account. A follow-up never adds a class to a plan.
- **Steps to see a finding again** (`GET /api/findings/{id}/steps`): what
  its answer was compared with, then the request that showed it, each a
  sentence and a command that sends the same request — made from the proof
  that was kept, masked as it is.
- **A database's complaint about a quote confirms itself.** Where a quote in
  a value makes a page show a database's syntax error, the value is asked
  about twice more: with the quote once, and twice. An error that comes with
  one and not with two is the query's own, and the finding is established
  (*SQL injection: a quote in … breaks the query*) instead of a lead that
  waits for a person. A plan's estimate counts the two requests.
- **Two more read-only tests at query parameters**: a redirect behind an
  allow-list that looks for the allowed address anywhere in the value, and a
  parameter that is taken as a query operator when sent as an object
  (document databases).
- **Scan configuration → Attack values**: what the SQL-injection and
  command-injection classes write after a value — a condition and its
  opposite, a pause in one database's syntax, an echo, a wait — is a list an
  administrator can add to, and a definition package can carry (kind
  `AttackValueSet`). Each value is held to what its class promises before it
  is saved, whoever wrote it: one pause, one echo, a condition joined with
  AND, and nothing else. A value with a second statement, another command, a
  redirection or a table's name is refused with the reason. Oracle's pause
  is built in beside MySQL's, PostgreSQL's and SQL Server's, and the
  database an error names is tried first. A plan that sends these classes is
  stale once the values it was approved with have changed. Upgrading adds
  one table (`scan_attack_values`).
- **Proof of impact** (project → Settings → *Depth of testing*; off unless
  switched on): where a scan with both keys proves SQL injection, it reads
  one harmless fact through the same condition — the database's own name
  for its version, its first 32 characters, for at most two findings a scan
  — and the finding carries it. No table is named and no row is read. The
  plan says so and counts the requests.
- **Filters in scope** (the same panel; off unless switched on): where
  something in front of the application refuses a value, a scan with both
  keys writes the same value up to six other ways (keywords in mixed case,
  tabs or line breaks for spaces, encoded once more). The finding says which
  spelling was served, and that a filter can be passed is a finding of its
  own. The scan's User-Agent, rate and request log do not change. Switched
  off, a refused place is noted as not tested.
- A finding from the reflection check and the injection probes now carries
  **the request that showed it and the one it was compared with**, where it
  was found at a path segment, a header, a cookie or by one of the tests
  above.
- **A scan asks about more than query parameters.** The reflection check and
  the injection probes also ask about path segments that hold an id or a
  file name (`/orders/17`, `/download/report.pdf`), the request headers
  `Referer`, `X-Forwarded-For` and `User-Agent`, and cookies the application
  set that are not the session — up to 40 such places a scan, GET only. A
  finding there names the place ("the request header Referer"). With both
  keys, the SQL-injection and command-injection classes attack up to 16 of
  those places too, and the fields of a JSON body or a form that a page's
  script was seen to send. A scan with these checks sends more requests; the
  plan's estimate counts them and its notes say so.
- **A scan finds an application that is drawn in the browser.** A crawl reads
  its pages' script files for the addresses of the application's own API and
  the views of its router, and asks for each address once, by GET, like a
  link (never one named for what asking for it does). With a browser, views
  kept in the fragment (`#/search`) are opened, and so are up to eight things
  a page keeps folded shut — a menu, a tab, a section — never a button named
  for what pressing it does, never anything in a form.
- **Only reads**: in a target's Function Catalog a person can mark a function
  sent by POST as one that only reads (a search, a filter). The read-only
  checks may then send it a body without the project's destructive
  authorization. It is that person's word, one function at a time; an API
  token cannot give it; the audit log records it. Nothing is marked until
  somebody marks it.
- A scan keeps **every place it could put a value in**, as one list
  (`GET /api/scans/{id}/places`): query parameters, form fields, JSON fields,
  path segments, request headers and cookies, with where each was learned and
  what kind of value was seen there. No value is kept. Upgrading adds a
  column to `scans` and three to `catalog_functions`.
- **AI level: No AI, Less, Half or Full** (Admin → AI settings, *How much
  AI*; `RS_AI_LEVEL`). With a model configured, every agent used to ask it.
  The level says which do, by what they cost — how often they ask:
  - **No AI**: no agent asks a model.
  - **Less**: a model plans — the round designer, the scan planner, the
    review of an uploaded specification, the input-test designer. A few calls
    a pentest.
  - **Half**: and it rates findings that are High or Critical or not yet
    confirmed, writes fix advice for one finding when a person asks, reviews
    an uploaded app and writes a report's summary.
  - **Full**: every agent, for every finding.

  Where the level leaves an agent out, its built-in form answers and the
  proposal says why. A project can choose a lower level than the
  installation's (project → Settings → *How much AI*), never a higher one.
  Beside it: a **second model for the agents that read findings** (triage,
  fix advice, compliance mapping — `RS_AI_BULK_MODEL`), which with hosted
  Claude is also asked to think no longer than a rating needs; and **the most
  tokens a month may spend** (`RS_AI_MONTHLY_TOKEN_CAP`), after which the
  built-in forms answer until the month ends. The page shows what the month
  has spent. Upgrading adds columns to three tables.
- **One account asks a model for at most 120 proposals an hour**
  (`RS_AI_PROPOSALS_PER_USER_PER_HOUR`; 0 for no limit). The next is refused
  with 429 and a batch stops there.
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
- **A scan has a time limit** (Scan configuration → *Scan time limit*, four
  hours unless changed; 0 for none). At the limit the scan sends nothing
  more, keeps what it found and is a partial result that says so, as with
  the request budget. Nuclei and ZAP get what is left of it when they start.
  A plan made before the upgrade has no limit.

### Changed
- **The crawl's page cap counts pages.** An API's answers, redirects and
  errors are counted beside it, twice as many (30 and 60 by default), and
  what looks like a page is asked first: an application that names sixty
  addresses of its API in its script no longer uses the cap up before its
  pages are read. A plan's estimate is larger for it, about three times
  for the per-page checks; what a scan sends grows by what answers.
- **A scan's request budget is 50,000 by default**, not 5,000. Nuclei and
  ZAP now count against it, and ZAP's attack on a large application used up
  5,000 by itself. A budget an Admin set is kept. A new engagement suggests
  200,000 requests in all (it was 20,000); what a person approves is still
  what holds.
- **Script files are read to 4 MB**, not 1 MB: a credential or a library's
  version past the first megabyte of a bundle was never seen.
- **A description of its API a target serves is kept whole**: one longer
  than 64 kB was cut short, was then not a document, and was never offered
  to the Function Catalog. It is asked for once more, to its end.
- **A site that keeps its pages at one path is more than one page to the
  crawl**: `index.php?page=about` and `index.php?page=contact` are told apart
  by the parameter that says which page it is (a name, not a number: `page=2`
  is still the second page of a list), up to 20 a path.
- **Nuclei is handed the crawled pages that take parameters** (20 at most),
  each as it is asked with them, beside the base URL and the approved
  functions.
- **The object-access check also asks about the calls the scan's browser
  saw**: the GET calls a page's own script made are asked for again as the
  other accounts in the same run. Sending them to the Function Catalog is
  still a person's step, and nothing that writes is sent.
- **An installation with a model configured runs at the AI level Less after
  the upgrade.** A model goes on planning rounds, scans and input tests;
  triage, fix advice, compliance mapping, the app review and the report
  summary are answered by their built-in forms until the level is raised
  (Admin → AI settings, or `RS_AI_LEVEL=full` for what it did before). An
  installation on the built-in proposer sees no change.
- **A target that stops answering no longer costs the rest of a scan's
  requests.** After ten requests in a row to it went unanswered, the check
  that was asking ends and says so. Each later check asks once whether the
  target answers again; after three that find it does not, the rest are not
  run. A target that was down from the start fails the scan after about a
  dozen requests, where every check used to try all of its own.
- **A target that answers "too many requests" is waited for.** On 429, or
  503 with a `Retry-After`, the scan waits what the target named (30 seconds
  at most a time, ten minutes in all a scan) and asks a request without a
  body once more. Three such answers in a row and it halves its own rate,
  down to an eighth of the plan's; it takes that back as the target stops
  saying so, and never goes above the plan's rate. A request that was asked
  again is judged by its second answer. A target that answers every request
  so is not waited on: after three waits that changed nothing the scan goes
  on, at the slower rate.
- **A scan whose worker dies keeps what it had found.** Each stage of a scan
  now writes down what it found as it ends. A scan closed out because its
  worker was killed, crashed or lost its host — or because its own last write
  failed — is closed out with those findings, and says so: it used to read
  "failed", with none. What the stage at work had found so far is still lost.
- **A worker that has gone is noticed after 90 seconds** of silence instead
  of 180 (`RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`).
- **Withdrawing a project's destructive authorization ends a destructive
  scan that is running**, within a poll; what it had found is kept. It used
  to stop the next such scan and leave the one that was sending.
- **More links are recognised as doing something when merely asked for**,
  and are left alone by a scan that may not change anything: the list has
  some sixty more words (lock, like, publish, restart …), among them words
  for deleting, cancelling and blocking in Indonesian, Spanish, Portuguese,
  French and German. Words that as often name a page with a form on it (pay,
  send, transfer) are left out, as checkout always was. A target's scan
  settings take words of its own (*Words for links that change something*).
- **A form sent by GET that takes an e-mail address, a telephone number or a
  message is neither crawled nor probed**: probed like a link, it would have
  sent a mail a request.
- A request with a body is no longer sent a second time after the scan
  signed in again; the session is back for the next request.
- The scan's browser now starts on a fresh install: with its sandbox where
  the host allows it, and without where it does not (`RS_RENDER_SANDBOX=auto`).
  Before, it did not start until an operator set `RS_RENDER_NO_SANDBOX=true`,
  and a scan's input tests ended incomplete.
- A scan's page shows, for each check, a state and its numbers. What the run
  recorded in its own words (an engine's error, what was left out) opens
  behind an ⓘ for an administrator only.
- The Coolify compose file passes the settings for single sign-on, mail,
  notifications, the browser and the callback address.
- **Nuclei keeps to a scan's own rate.** It was told the rate of its own
  setting (20 requests a second by default) whatever the plan said, so a scan
  approved at 4 a second had an engine sending 20. Its setting is now a
  ceiling (*Nuclei rate, at most*): a scan's rate applies when it is lower.
  A scan with Nuclei takes longer for it.
- **The request budget counts what Nuclei and ZAP send.** It bound the
  built-in checks only. The scope proxy now lets through what is left of it
  and refuses the rest, the scan says how many requests were not sent, and an
  engine is not started when nothing is left. A scan that relied on an engine
  sending past the budget ends as a partial result: raise *Request budget* in
  Scan configuration for it.
- **A scan's request log holds what the engines asked for**, under the
  engine's name: each request over plain HTTP, and each tunnel over HTTPS as
  `CONNECT host:port` (the proxy does not see the requests inside one).

### Fixed

- **The root compose file now hands the run and planning seats their own
  address and key, and the per-project caps.** `compose.yaml` passed
  `RS_AI_RUN_MODEL` but not `RS_AI_RUN_BASE_URL`, `RS_AI_RUN_API_KEY`,
  `RS_AI_PLANNING_BASE_URL`, `RS_AI_PLANNING_API_KEY`,
  `RS_AI_PROJECT_MONTHLY_TOKEN_CAP` or `RS_AI_PROJECT_MONTHLY_COST_CAP` to the
  API and the worker, so values set in `.env` did not reach them; the Coolify
  stack already passed them. `.env.example` names them now, and the test of the
  compose files holds all six.
- **The round designer could not propose most of the families of tests that
  change state.** The facts a model is sent named each family under a field
  the masking of secrets reads as a key, so the longer names (SQL injection,
  command injection, file upload, API access control, network services and
  two more) reached the model masked, and a model cannot propose what it was
  never shown. The built-in form was not affected. The field has another
  name now and a test holds every family's name to reaching a model as it
  is. Found by the new AI evaluation suite.
- **The one-time mark around untrusted text in a prompt was now and then
  masked as a telephone number** on its way to a model (about one prompt in
  ten thousand). The marks still matched each other and nothing was seen to
  break; the mark is now drawn from letters, which nothing masks.

- **A report in Indonesian named Bank Indonesia's payment rules without one
  of them.** The framework's Indonesian name left out PADG 32/2025, which
  its English name and its catalogue cite, so the two languages of the
  same report named different sets of documents. The names now carry the
  same rules. A test holds every framework's name to the same numbers in
  each language, every report string to a text in each language with the
  same blanks, and every string the code asks for to the tables. A string
  that is missing all the same is no longer passed over silently: the
  report is still written, with the English text in the gap, and the gap
  is written to the log.
- **A function whose API description makes credentials optional is read
  as one anybody may call.** An OpenAPI operation with `security: [{}]`
  (OpenAPI 3.0.3: "To make security optional, an empty security requirement
  ({}) can be included in the array") was catalogued as a function for
  signed-in users, and a scan then reported it for answering without a
  session. Seen in the benchmark run of OWASP crAPI with its own
  description; recorded in `tools/benchmark/tuning.yaml`.
- **A scan no longer gives up its session over a refusal that was the
  request's own.** A scan with the destructive authorization sends requests
  with a body. Where the target answered one as to someone logged out — a
  token the request itself carried was turned away, a sign-in form refused
  what a test typed into it — the scan signed in again each time and, after
  five such sign-ins, called the session lost and sent nothing more as that
  account for the rest of the scan. It now asks the target's logged-in check
  first, where the target has one: if the check passes, the session was not
  lost, nobody is signed in again and the scan goes on. A session that is
  really dropped is signed in to again as before. Found on OWASP crAPI in
  the benchmark; set a logged-in check on a target to get the benefit.
- **A record's id is no longer taken for a card or a telephone number.**
  An id is a UUID, and about one in two thousand has sixteen digits in a
  row (hyphens included) or the shape of a telephone number. On its way to
  a model such an id was masked, and the model's answer about that record
  named nothing and was dropped: in a specification of 95 functions, about
  one review in twenty left a function pending for it. Stored proof lost
  the id in the same way. The rules for cards, telephone, identity and tax
  numbers no longer mask inside a UUID that stands by itself; a number
  beside one is masked as before.
- **A retest round's counts agree with its list.** While the engine was
  finishing an item, the round could for an instant show it as fixed in the
  list and as running in the counts above it. The counts are now taken from
  the items shown.
- **An app's missing build protection is no longer mapped as a browser's.**
  A mobile app's finding filed under CWE-693 — *Native libraries without
  full RELRO*, an executable not built as PIE — was proposed the controls of
  a missing browser header, with the reason "a browser protection the server
  does not switch on". It is now mapped as secure coding, with its own
  reason: PCI DSS 6.2.4, ISO/IEC 27001 A.8.28, MASVS-CODE-4, and OJK's and
  Bank Indonesia's secure-coding provisions. A proposal made before stays as
  it was: reject it and ask again.
- **A disabled field its page shows again unchanged is no longer a lead.** A
  profile's role or address, sent with another value and shown as it was:
  the application kept its own, and there is nothing for a person to confirm.
- **A page named `exec` is tested again.** `exec` had been added to the
  words that mark a link as doing something when merely asked for, and the
  page a command is typed into was then neither read nor attacked: the tests
  for command injection were never sent where they belong. The word is off
  the built-in list (`execute` stays); a target's own scan settings can name
  it where an application does run something at such an address.
- **A pentest goes back for the pages a reconnaissance left alone.** A
  read-only round does not follow a link named for what it does (`/cart/add`,
  `/jobs/5/execute`), and it was then complete: no later round crawled, so a
  page behind such a name was never tested. Where the project allows
  state-changing tests, such a reconnaissance is proposed once more, in the
  round that carries both keys and follows those links.
- **An engine keeps a share of the request budget for later stages only
  where there are any.** In a run with nothing after Nuclei or ZAP, all that
  is left is the engine's.
- **A retest asks where the finding was found.** A finding at a request
  header, a cookie or a segment of the path is asked about at that place; a
  finding in the body of a function marked *Only reads* is not retested by
  guessing (a scan scoped to the function asks again).
- **A person pinned to one organization could approve, reject or file a
  proposal of another**, knowing its id: reading a proposal checked whose it
  was, deciding one did not. It is now not found, as when read.
- **An air-gapped installation could ask a model outside its network**:
  `RS_AI_MODE=self_hosted` with `RS_AIR_GAPPED=true` took any address. An
  address that is, or resolves to, a public one is now refused, and the AI
  Console says so. A self-hosted model is also never reached through a proxy
  the environment names (`HTTPS_PROXY`).
- **A model call that failed left no record**, although the prompt had been
  sent. The audit log now holds it (`ai.propose_failed`): who asked, for
  what, which model, and the kind of failure — not the prompt.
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
- **A refused permission is in the audit log.** When an account asks for
  something its role does not allow, or an API token asks for something
  only a signed-in person may do, the refusal is now written to the audit
  log as `access.refused`: who, from which address, which route and which
  permission it needs. The same account at the same route is written once
  an hour, so a script that keeps asking does not fill the log; the
  process log has a line for every one (`riftscope.access`). The entry
  names the route as it is declared (`PATCH /api/users/{user_id}`) and
  nothing the request carried. Not written this way: a request with no
  sign-in (401), a record outside the asker's projects (answered "not
  found"), and the refusals a page decides by its own rules, such as a
  read-only token that tries to write (`docs/guide/install.md`, *Send the
  audit log to a SIEM*). Nothing to do on upgrade.
- **Every signed token says what it is, and is read only as that.** One
  key signs a session, the note between the two steps of a sign-in and the
  note that ties a SAML request to a browser. Each now names its kind in
  its header and its audience among its claims, must say when it was
  issued and when it ends, and is refused as anything else: the note a
  person holds after the password alone is never a session. Nothing to do
  on upgrade (everyone signs in again once with this version, below). An
  OpenID Connect ID token is checked once more for its issuer and its
  audience after the library's own checks: one that names several
  audiences without naming this client as the authorized party (`azp`) is
  now refused with *Single sign-on returned an invalid token*
  (`deploy/README.md`, *Sign-in*).
- **Sessions have records: everyone signs in again once, a session ends
  when it goes unused, and it can be seen and ended.** Until now a session
  was a signed cookie and nothing else, so one session could not be ended
  without ending all of an account's, and nothing ended a session that
  was left open. Each session now has a record on the server (migration
  `0095`, a new table `user_sessions`). **On upgrade everyone is signed
  out once**, at the first start of this version: a cookie from before
  names no record. What changes for people:
  - A session ends when its holder has done nothing for 60 minutes
    (`RS_SESSION_IDLE_MINUTES`). A page left open refreshes itself, and
    that no longer keeps it signed in: someone who watches a scan for an
    hour without touching the page is asked to sign in again. The eight
    hours a session lasts at most are unchanged (`RS_SESSION_TTL_MINUTES`,
    which the compose files now hand to the API; they did not before).
  - **Sign out** ends the session in that browser only. It used to end
    every session of the account. To end the others: **Account menu →
    Sessions**, which lists where the account is signed in and ends one
    session or all the others.
  - Confirming who you are (before deleting a project, making a token)
    ends the session that browser had, at once; it used to stay valid
    until it expired.
  - Turning the second factor off, or making new recovery codes, ends the
    account's other sessions.
  - An administrator sees and ends an account's sessions under **Admin →
    Users** → **Sessions**, and can end everyone's but their own.
  - Over https a cookie under the bare name `rs_session` is no longer read
    as a session.
  API tokens are not sessions and are untouched. A script that holds a
  session cookie keeps its session in use with every request
  (`docs/guide/install.md`, *Sessions*).
- **A password someone else made for an account expires.** The first
  administrator's password, one an administrator typed for a new account
  and one from *Reset password* already had to be changed at the first
  sign-in. They are now also refused when that first sign-in does not
  happen within 72 hours (`RS_TEMPORARY_PASSWORD_HOURS`): the answer says
  that the password was temporary and has expired, and an administrator
  makes a new one. **On upgrade:** an account that was given a password
  more than 72 hours ago and never signed in with it is refused from the
  first start of this version, until its password is reset. Where that is
  the only administrator, `docker compose exec api python -m app.seed
  temporary-password <email>` prints a new temporary password once, from
  the server's shell. A password its owner chose is never refused for its
  age.
- **Some passwords are now refused when they are chosen.** Until now a
  password was checked for length only (12 characters). Changing a
  password, typing one for a new account, and `RS_ADMIN_PASSWORD` at the
  first start now also refuse a password that is on the short list of
  common passwords RiftScope ships (or built from that list's words with
  digits and punctuation: `Password2026!!`), a simple pattern
  (`qwertyuiopasdfghjkl`), or built from words that are easy to guess
  here: the product's name, the installation's host name, the account's
  own address and name, and the words in `RS_PASSWORD_CONTEXT_WORDS`. The
  answer says which. Passwords that are already set keep working and are
  not looked at again. There is still no rule about digits, capitals or
  signs. The shipped list is short, of our own writing, and is not a list
  of breached passwords: an operator installs fuller lists as files in
  `RS_PASSWORD_LIST_DIR` (text, or SHA-1 hashes in order), and nothing is
  fetched from the network, so an installation without one checks the
  same. **Admin → System check → Password lists** warns while no list is
  installed (`docs/guide/install.md`, *Passwords*).
- **Cookies are named with the `__Host-` prefix where the installation is
  on https.** The session cookie is `__Host-rs_session`, and the three
  short-lived cookies of a sign-in (the note between the two steps, the
  OpenID Connect request, the SAML request) are named the same way. A
  browser keeps such a cookie only when an https page set it, for this host
  name alone and with `Path=/`, so another host of the same domain, or a
  plain-http page, cannot plant or overwrite one. A cookie under the old
  name (`rs_session`) is not read there and is removed at the next sign-in
  (everyone signs in again once with this version: the entry on sessions,
  above). A sign-in that was half-way through its second step or at the
  identity provider during the upgrade starts again. On plain http nothing changes. A script
  that sent the cookie by name to an https installation must send the new
  name, or better, an API token.
- **Failed sign-ins are limited for each client, not only for each
  account.** After 30 failed sign-ins from one address in 15 minutes
  (`RS_SIGN_IN_CLIENT_FAILURES`, `RS_SIGN_IN_CLIENT_WINDOW_MINUTES`) that
  address is answered "Too many failed sign-ins from this network" until
  the window has passed, whatever account it names. It stops one client
  trying a common password against every account, which the lock on an
  account never saw. People who are signed in notice nothing. A client that
  is held is one entry in the audit log. The Coolify stack ships with the
  limit off (`0`), because there every request reaches the API from the
  platform proxy's address and everyone would share one count: limit by
  client at that proxy. `deploy/README.md` (*Sign-in*) now sets out both
  limits and every way into the installation in one table.
- **react-router 7.18.7.** The web app's router is updated from 7.18.4,
  for which the package audit listed two high advisories, fixed in 7.18.5.
- **A scan no longer goes through an outbound proxy it was not told to
  use.** Where the environment of the process that scans names a proxy for a
  target (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`), the proxy looks the
  target's name up for itself, and the scan could not hold its connection to
  the address it had vetted — which it then silently did not. Such requests
  are now refused, the scan says why, and *Admin → System check* shows it
  (*Scan connections*). See *Upgrading*.
- **Form fields are no longer filled with `example.com` addresses.** A form
  that mails or fetches what it is handed was made to contact a real host of
  somebody else's. The fillers are now under `riftscope.invalid`, which
  never resolves.
- **A credential sent in an address no longer reaches the scan worker's log
  or a scan's error.** An API key in a query parameter, or a login sent by
  GET, was written in clear to the worker's log on every request, and into a
  scan's error and timeline when its login check could not be reached. Both
  are masked now, as the request log always was. A worker log written by an
  earlier version may hold such a key: rotate it, or remove the log.
- dnspython 2.9.2, opentelemetry-api 1.45.2 and pypdf 6.21.4, for the
  advisories against the versions before them.
- CI asks the advisory databases about the locked dependencies on every push.

### Upgrading
- Migration `0095` (a table, `user_sessions`); the api applies it when it
  starts. Everyone signs in again once. The scanner's database account is
  to hold nothing on the new table: the shipped stack sees to it at each
  start; where that account was made by hand, run `python -m app.dbroles
  grant-scanner <role>` again (`docs/guide/install.md`, *Database accounts
  for the scanner and the listener*). The system check warns until then.
- Migration `0075j` (columns on `users`; tables `user_recovery_codes`,
  `sign_in_settings` and `saml_replay`); the api applies it when it starts.
  The API now depends on `signxml` (and names `lxml`, which it already
  installed). A second factor's secret is encrypted with `RS_SECRET_KEY`:
  changing the key leaves recovery codes working and every authenticator
  app's codes refused, until an administrator resets the factor.
- **Scans may send ten times as much as before** where *Request budget*
  (System → Scan configuration) was never changed: the default is now 50,000
  requests a scan. Set a figure there to keep a lower one. Plans made before
  the upgrade keep the budget they were approved with; the scan's time limit
  (240 minutes by default) is unchanged and ends a slow scan first.
- Migrations `0056` (a column on `scan_executors`), `0057` (a schedule's
  time zone) and `0059` (a table, `scan_checkpoints`); the api applies them
  when it starts.
- **An installation whose scan worker (or API, where it runs the scans) has
  `HTTP_PROXY` or `HTTPS_PROXY` set**: scans of targets that proxy would
  carry now fail with "an outbound proxy is set in the environment". Add the
  targets to `NO_PROXY`, unset the proxy for that process, or — to keep
  scanning through it — set `RS_SCAN_ALLOW_ENV_PROXY=true`. Webhooks,
  trackers and updates go through the proxy as before.
- An installation that set `RS_SCAN_SIGNAL_GRACE_SECONDS` to 90 or more and
  left `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` unset does not start until one of
  them is changed: the first has to stay below the second, whose default is
  now 90. The message says so.
- `RS_RENDER_NO_SANDBOX=true` keeps meaning what it meant.
