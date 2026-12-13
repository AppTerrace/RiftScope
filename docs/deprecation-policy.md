# Deprecation policy

What RiftScope promises about the things other programs and people build on: its API, its configuration, the files it writes and reads, the editions of standards it maps to, and the versions of the engines it runs. A promise here is kept by a test or a register entry where one is named; where it is kept only by the people who change the code, the text says so.

The register of what is deprecated today is `api/app/deprecations.yaml`. It has one entry on 12 December 2026.

## 1. The rule

1. **Nothing a customer relies on is removed, renamed or changed in meaning without notice.** Adding is not a change in this sense: a new route, a new optional field in a response, a new setting with a default that keeps today's behaviour, a new key in an export under the export's own rule (section 3).
2. **Notice is three things, on the same day:** an entry under *Deprecated* in `CHANGELOG.md`; an entry in the register that says what to use in its place; and, for a route of the API, two response header fields (section 2).
3. **The older form keeps working for at least 180 days after the release that carried the notice.** The register's `not_removed_before` is that day. Passing it removes nothing: removal is a later change with its own entry under *Removed* in the changelog, in a release whose notes name it under *Upgrading*.
4. **The one exception is a vulnerability.** Where keeping the older form working is itself the weakness, it is removed or changed in the release that fixes it, and the changelog's *Security* section says what stopped working and why. The session cookie's rename and the sign-in on the API description, both made in December 2026, were of this kind.
5. **Stored data is never deprecated.** What an installation already holds is read by every later release, or converted by a migration that the upgrade runs. A finding keeps the edition of a standard it was issued under, and a report its manifest (`docs/adr/0014-traceability.md`).

The period of 180 days is this policy's own figure, set on 12 December 2026. `SECURITY.md` has the support period of a release as a field the owner has yet to fill in; when it is filled in, the longer of the two holds.

`api/tests/test_deprecations.py` holds the register to points 2 and 3: an entry has every field, its day of removal is 180 days or more after its release, it is named in the changelog, and the code it says keeps the older form working exists.

## 2. The API

The product's API is served under `/api` with no version in its path. That is a fact of the code today (`api/app/main.py`), not a choice this policy defends: it means there is no second version to move to, so the rule above is all a client has.

- **A client can rely on:** a route's path and method; the fields of a response that the API description (`/api/docs`, after sign-in) lists; the meaning of a field; the permission a route asks for not becoming wider than its description says.
- **A client cannot rely on:** the order of keys in a JSON object; the wording of an error's `detail`; a field the description does not list; how long a request takes.
- **A deprecated route says so in its response.** RFC 9745, section 2.1: "Deprecation is an Item Structured Header Field; its value MUST be a Date". The response carries `Deprecation: @<seconds since 1970>` for the day of the notice, `Link: <docs/deprecation-policy.md>; rel="deprecation"`, and, once the release is out, `Sunset: <HTTP-date>` (RFC 8594, section 3) for the day before which it is not removed. RFC 9745, section 4: "The timestamp given in the Sunset HTTP header field MUST NOT be earlier than the one given in the Deprecation header field"; the register's reader refuses an entry that would break this. The route answers exactly as before (RFC 9745, section 5).
- **A deprecated field of a response** has no header: it is named in the register and the changelog, and its description in the API description says "deprecated".
- **A change that cannot be made by adding** (a different shape for the same resource) is made as a new route beside the old, and the old is deprecated under the rule.

No route is deprecated on 12 December 2026.

## 3. Files and formats

Each format names itself and its version inside the file. A reader checks the name before anything else.

| Format | Identifier today | Written by | Read by | What a new version means |
|---|---|---|---|---|
| JSON export of a report, and of the difference between two reports | `meta.schema` with `meta.schema_version` 1.2 | RiftScope | The customer's own tools | `docs/report-export.md`: "A key **added** to a closed object is a new **minor** version"; "A key **removed, renamed or changed** in type or meaning is a new **major** version". Every published schema file stays in `api/app/reporting/schemas/` byte for byte, with its digest. A new major version is written beside the old for at least the notice period, and the request says which |
| SARIF | 2.1.0 (OASIS) | RiftScope | Code-scanning tools | The publisher's. A later SARIF version is added as a second writer; 2.1.0 stays for the notice period |
| Tracker export (CSV, XLSX) | Column headings | RiftScope | People, spreadsheets | Columns are added at the end; a heading is not renamed or removed without notice |
| Offline bundle | `riftbundle/2` | Update Server | RiftScope | Today RiftScope reads this format and no other; a newer one is refused with a message to upgrade RiftScope first (`api/app/offline/package.py`). When a later format arrives, its reader keeps reading this one for the notice period at least, because a bundle is carried by hand to an air-gapped installation and may be weeks old |
| Definition package | `riftdef/1`, content schema `defs.riftscope/v1` | Update Server | RiftScope | As for a bundle |
| Standards in the `taxonomy` package | `riftscope-standards/1` | Update Server | RiftScope | As for a bundle: an index in another format refuses the package with a message that this RiftScope cannot read it (`api/app/offline/standards_package.py`). The files inside are the registry's own form (`docs/adr/0021-standards-registry.md`) |
| Check entries in the nuclei-templates package | `riftscope-checks/1` | Update Server | RiftScope | As for a bundle: a file with a part this RiftScope does not know refuses the package with a message to upgrade first (`api/app/offline/checks_package.py`); a new version is a new format name, read beside this one for at least the notice period (`docs/plugin-contract.md`, section 3) |
| License | `riftlicense/2`, and the form before it, which names no format | Update Server | RiftScope | A license issued under an older form verifies for as long as it is valid (`api/app/offline/license.py`) |
| Signature envelope | `riftsig/2`, each signature with the name of its scheme (`ed25519`, `ml-dsa-65`); `riftsig/1` and a bare 64-byte signature, which name none and mean `ed25519` | Update Server, vendor tools | RiftScope | The two older forms verify for as long as what they sign is valid, and one Ed25519 signature is still written in them, so a build from before `riftsig/2` reads it. `riftsig/2` is written only for a signature of another scheme or for more than one; such a build refuses it with a message to upgrade first. A scheme name this build does not know refuses the file the same way. Which schemes must be present is a setting (`RS_SIGNATURE_SCHEMES`): section 4 (`api/app/offline/signing.py`, `docs/adr/0030-crypto-agility.md`) |
| Activation request | `riftactivation-request/1` | RiftScope | Update Server | When a later form arrives, the Update Server reads this one for the notice period. Nothing holds that today but the people who change the two repositories |
| AI model catalogue, check registry, standards registry, prompt versions | `apiVersion` or `version` in each file | RiftScope's own data | RiftScope | Data that ships with the release that reads it. An installation's own replacement file (`RS_AI_CATALOG_FILE`) is configuration: section 4 |

## 4. Configuration

- A setting (`RS_…`) is not renamed or removed without notice. While the notice runs, the older name is read and means the same.
- A value a setting accepts is treated the same way. The register's one entry is of this kind: the hosted AI mode's older name.
- A default changes only when the new default keeps an existing installation's behaviour, or the change is named under *Upgrading* in the changelog.
- A setting that is refused at start (a missing key, an unsafe combination) is a safety rule, not a deprecation, and can arrive without notice; the message says what to set.

## 5. Editions of standards

- A new edition is added as data beside the old one (`docs/standards-watch.md`, section 3).
- The older edition's file stays for as long as a stored finding or a stored report cites it, which in practice is for good.
- Which edition **new** findings are filed under changes in a release, and the changelog says so under *Changed*. That is not a deprecation: nothing stored is rewritten.

## 6. Engines and the runtime

- The versions of Nuclei and ZAP, the Python and Node runtimes and PostgreSQL are fixed in the images (`api/Dockerfile`, `deploy/`). A newer engine version is an upgrade, named in the changelog; it is a deprecation only where something a user could see stops being reported, and then the rule applies to that.
- A major version of PostgreSQL stops being supported by a release only with notice, because an on-premises installation has to move its own data.
- A check's own version is part of a finding's record (`docs/adr/0021-standards-registry.md` and the check registry): a check that is withdrawn is not deleted from the registry file, so that a stored finding still resolves to what the check was. Nothing but review holds that today.
- A delivered check (`docs/plugin-contract.md`, part 1) stays readable after its release is withdrawn or pruned, from the copy of that release's `checks.yaml` kept under the offline data directory; nothing prunes those copies.
- The engine adapter contract (`engine_contract.CONTRACT`) has no notice period: adapters ship with the build and are raised with it.

## 7. What this policy does not do

- It does not give a release a support period: that is `SECURITY.md`'s, and the owner's to fill in.
- It does not version the API. If a `/api/v2` is ever needed, this file is rewritten first.
- It is not enforced on the Update Server's own API, which only RiftScope and the vendor's console call; the formats the two exchange are in section 3.
