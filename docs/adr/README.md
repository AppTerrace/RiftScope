# Architecture decision records

One file per decision that shapes how RiftScope is built: what was decided, why, and what follows from it. A record is written when the decision is taken, in the commit that first acts on it.

- Copy `0000-template.md` to the next number and a short name.
- A record is not edited after it is accepted, except to mark it superseded and name the record that replaces it.
- Where a standard's wording drove the decision, quote the clause and name its source.
- The plan documents under `docs/plan-*.md` hold the decisions taken before these records began; they are written up here as the code they describe is next changed.

| No. | Decision | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | accepted |
| [0002](0002-standards-programme-scope.md) | The scope of the standards programme | accepted |
| [0003](0003-a-gate-run-outside-the-ci-service.md) | A gate that can be run outside the CI service | accepted |
| [0004](0004-claim-words.md) | Two claim words are written nowhere, and a report with one is not released | accepted |
| [0005](0005-authorization-record.md) | A project's authorization is a record in versions, and the gate holds the project inside it | accepted |
| [0006](0006-project-halt.md) | The testing of one project can be halted, and resumed by a named person | accepted |
| [0007](0007-rate-ceiling.md) | The record's rate ceiling binds every sender, and processes share one clock | accepted |
| [0008](0008-who-receives-traffic.md) | A sign-in host is named in the authorization record, and the installation's own addresses are denied by default | accepted |
| [0009](0009-engine-hold.md) | Nuclei and ZAP run in a network whose only way out is the scope proxy | accepted |
| [0010](0010-impact-classes.md) | Every check declares an impact class, and a scan is held to the classes its plan carries | accepted |
| [0011](0011-evidence-integrity.md) | Stored evidence and stored reports carry a digest; evidence also the time it was sent, and it is kept when newer evidence arrives | accepted |
| [0012](0012-audit-checkpoints.md) | The audit log is checkpointed with a signature, a released report has a signed manifest, and the application can have a database role that cannot rewrite the log | accepted |
| [0013](0013-evidence-gate.md) | A finding records what stands behind it and who signed it off, and a report is not released without both | accepted |
| [0014](0014-traceability.md) | A finding keeps the mappings it was issued under, and a stored report says which standards and versions it used | accepted |
| [0015](0015-ai-data-boundary.md) | Every call to a model goes through one boundary, and a request a model inside the installation declined stays inside | accepted |
| [0016](0016-keys-roles-transport.md) | One key per purpose, a database account per process, and TLS the stack can end itself | accepted |
| [0017](0017-encryption-at-rest.md) | Evidence and backups encrypted by the application; the rest by the disk | accepted |
| [0018](0018-access-control.md) | A project can be closed to all but its named members; two tests walk every route for a permission and for what it shows of such a project; a second factor by role, and a confirmation before three actions | accepted |
| [0019](0019-privacy-controls.md) | A retention period per class of data with a sweep that says what it removed; new audit entries name a person by id and a keyed pseudonym; an account can be erased and an organization deleted, and the audit log is not rewritten for either | accepted |
| [0020](0020-release-integrity.md) | A released image carries the vendor's public key and no signing tools, and its build checks both; the image file for installations without a network is signed and checked before it is loaded; base images are named by digest, Debian packages come from one dated snapshot, and built images are scanned | accepted |
| [0021](0021-standards-registry.md) | A standard is a versioned data file that says what it is, found by a loader; an added version is read with no change to code; the choices that are ours are a file of their own with reasons | accepted |
| [0022](0022-report-exports.md) | A SARIF file names the standards its results are filed under as taxonomies, and both SARIF files are held to the standard's own schema; a finding's retest record is printed with it; an acceptance that stands has a signed statement held against its audit entry; the Word report has the sections the PDF has; the JSON export follows a published, versioned schema | accepted |
| [0023](0023-release-description.md) | A release says what it is made of in CycloneDX 1.7, names its images by digest in one signed set, and is archived with its tag; the workflows are held to four rules by a check in the gate | accepted |
| [0024](0024-update-and-license-trust.md) | A vendor key endorses role keys for licenses, bundles, packages, the catalog and releases; a list a root signs revokes keys and withdraws licenses, travels in bundles and is kept in the offline data directory; a bundle has a last day of import; the vendor's tools sign through a program that holds the key | accepted |
| [0025](0025-ai-layer-interface-and-records.md) | The hosted AI mode names no provider and its backend, models, presets and prices are a data file; every seat can have an address of its own; every role's prompt has a version held against the code; a proposal keeps what the model was sent and answered, read by an administrator with an audit entry; a project has a month's cap of its own | accepted |
