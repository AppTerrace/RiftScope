# Standards watch

RiftScope maps its scans, findings and reports to published standards. Each standard has a publisher who changes it on the publisher's own day. This file says who looks, how often, where, and what is changed in the repository when a standard moves. It is the working copy of the baseline in `docs/standards-gap-matrix.md` (section 2): the matrix records what was read at the audit, this file is kept current after it.

- **Owner of the watch:** **[OWNER TO FILL: the person who does the quarterly review, and who stands in for them]**
- **How often:** once a quarter, by the last day of March, June, September and December, through December 2029 (the schedule is in section 4). A publisher's announcement between two reviews is handled when it is seen, and recorded in section 5 like a review.
- **What a review is:** every row of section 1 and 2 is read at its primary source, the day is written into the row, and the review is added to section 5, with what was found. A review that finds nothing changed is still recorded.
- **What tells that a review is overdue:** `uv run python ../tools/standards_watch.py` (from `api/`) lists every row that was read neither in the calendar quarter before today's nor since, and ends with exit code 1 if there is one. It reads this file and nothing else, and fetches nothing. The weekly maintenance workflow runs this deadline check. An overdue date alone cannot block a release.

Nothing in this file says that RiftScope meets a standard. It says which edition the product's data was written from and when a person last looked for a newer one.

### Check OWASP catalogue metadata offline

From `api/`, run `uv run --frozen python ../tools/standards_watch.py --alignment`.
This compares the WSTG, API Security Top 10, ASVS and MASVS rows with the
shipped files and the reviewed pins in `tools/standards_watch.py`. ASVS has
two representations of 5.0.0 and a retained 4.0.3 catalogue.

An error means a file, edition, identifier or source differs, a date is
invalid or retrieval is newer than the recorded review. The local gate and CI
run this consistency check. `REVIEW` flags overdue rows and explicit gaps
in the audit notes even when a recorded date is recent. Check the actual publisher before changing any dates. When
adopting a new edition, retain historical files and update the pins alongside
the watch row. Use `--today YYYY-MM-DD` to rehearse the quarterly cutoff.

Both modes reject a future last-read date anywhere in the watchlist.
The weekly workflow runs the deadline check even if another check fails.
The command reads local metadata only. It cannot establish whether the
publisher released a newer version or whether a product satisfies a control.

## 1. Standards and lists the product maps to

"Data" is the file or files of the standards registry (`api/app/standards/`, see `docs/adr/0021-standards-registry.md`) written from that edition. "Last read" is the day a person last read the primary source and found the edition in use to be the current one, or recorded the difference.

| Standard | Edition in use | Data | Primary source | Known ahead | Last read |
|---|---|---|---|---|---|
| PTES | 1.0, undated | `ptes_1.0.json` | pentest-standard.org (HTTP 503 at the audit; read from github.com/pentest-standard/docs, a mirror kept by the project) | Whether it is still maintained could not be confirmed | 2026-12-11 |
| NIST SP 800-115 | Final, September 2008 | `nist_sp_800_115_2008.json` | csrc.nist.gov/pubs/sp/800/115/final | No revision, draft or withdrawal note | 2026-12-11 |
| OWASP WSTG | v4.2 | `owasp_wstg_4.2.json` | owasp.org/www-project-web-security-testing-guide | "We are currently developing release version 5.0"; no date given | 2026-12-12 |
| OWASP Top 10 | 2025 (2021 kept for stored findings) | `owasp_top10_2025.json`, `owasp_top10_2021.json` | owasp.org/Top10 | None announced | 2026-12-11 |
| OWASP API Security Top 10 | 2023 | `owasp_api_top10_2023.json` | owasp.org/API-Security | None announced | 2026-12-11 |
| CWE | 5.0 (Schema 8.0), 28 October 2026 | `cwe_5.0.json` | cwe.mitre.org/data, cwe.mitre.org/news | 4.21 was issued beside 5.0 for readers of Schema 7.x; the next Top 25 | 2026-12-11 |
| MITRE ATT&CK (Enterprise) | v20.1 | `mitre_attack_20.1.json` | attack.mitre.org/resources/versions | The next numbered version | 2026-12-11 |
| OWASP Top 10 for LLM Applications | 2026 | `owasp_llm_top10_2026.json` | genai.owasp.org/top-10-for-llm-applications-2026 | The entries were renumbered from 2025 to 2026; expect the same of a later edition | 2026-12-12 |
| OWASP Top 10 for Agentic Applications | 2026 | `owasp_agentic_top10_2026.json` | genai.owasp.org | None announced | 2026-12-12 |
| OWASP AI Testing Guide | 1.0 | `owasp_aitg_1.0.json` | owasp.org/www-project-ai-testing-guide | None announced | 2026-12-12 |
| CVSS | v4.0 (specification document 1.2), with v3.1 beside it | none: the scoring is code (`api/app/scanning/cvss4.py`, `api/app/cvss31.py`), held to FIRST's published examples by `api/tests/test_cvss_first_examples.py` | first.org/cvss | No v4.1 announced. One of FIRST's 65 v4.0 examples is not reproduced; the test names it | 2026-12-12 |
| PCI DSS | v4.0.1, June 2024 | `pci_dss_4.0.1.json` | pcisecuritystandards.org (document library, behind a licence click-through: read by a person who has accepted it) | A request for comments ran in June and July 2026 "to help determine whether to revise" | 2026-12-11 |
| ISO/IEC 27001 | 2022, with Amendment 1:2024 | `iso_27001_2022.json` | iso.org/standard/27001 (the text is sold, not published) | None seen | 2026-12-11 |
| NIST CSF | 2.0, 26 February 2024 | `nist_csf_2.0.json` | csrc.nist.gov (CSWP 29) | None announced | 2026-12-11 |
| OWASP ASVS | 5.0.0, 30 May 2025 (4.0.3 kept for stored mappings) | `owasp_asvs_5.0.0.json`, `owasp_asvs_5_5.0.0.json`, `owasp_asvs_4.0.3.json` | github.com/OWASP/ASVS (tags) | None announced | 2026-12-11 |
| OWASP MASVS | 2.1 | `owasp_masvs_2.1.json` | mas.owasp.org/MASVS | Not read at the audit: it was outside the task's list | 2026-11-13 |
| NIST SSDF | SP 800-218, v1.1, 3 February 2022 | none: `docs/security/` is written against it | csrc.nist.gov/pubs/sp/800/218/final | Rev. 1 (SSDF v1.2) is an initial public draft of 17 December 2025, not final | 2026-12-11 |
| NIST IR 8547 | Final, 27 October 2026 | `nist_ir_8547_2026.json` (read through the product's own `riftscope_crypto_names.json`, which names the edition it was written for) | csrc.nist.gov/pubs/ir/8547/final | Its dates: quantum-vulnerable public-key cryptography deprecated after 2030 and disallowed after 2035. A new edition is read only once the table of names is written for it | 2026-12-12 |
| FIPS 203, 204, 205 | Final, 13 August 2024 | none yet (roadmap P2-1) | csrc.nist.gov | FIPS 206 (FN-DSA) and an HQC standard are not yet published as drafts | 2026-12-11 |
| CycloneDX | 1.7 (ECMA-424, second edition) | none: `tools/sbom.py` writes it | cyclonedx.org, ecma-international.org | 2.0 announced, not released | 2026-12-11 |
| SARIF | 2.1.0 (OASIS Standard) | none: `api/app/sarif.py` writes it, held to the schema by `api/tests/test_sarif_schema.py` | docs.oasis-open.org | 2.2 is a committee specification draft; its public review closed 18 November 2026 | 2026-12-11 |
| Bank Indonesia, payment system | PBI 2/2024 and the rules the file names | `bi_payment.json` | bi.go.id (peraturan) | PBI 10/2025 and PADG 32/2025 are read in part; the file says how | 2026-11-22 |
| OJK, commercial banks | POJK 11/2022, SEOJK 29/2022, POJK 21/2023 | `ojk_bank.json` | ojk.go.id (regulasi) | POJK 34/2025 (rural banks) is not mapped | 2026-11-21 |
| BSSN, government electronic systems | Peraturan BSSN 4/2021 | `bssn_spbe.json`, `bssn_4_2021.json` | peraturan.go.id (Berita Negara 2021 No. 541) | None seen | 2026-11-28 |
| Indonesia, personal data protection | UU 27/2022 | `uu_pdp_27_2022.json` | jdih.komdigi.go.id | An implementing regulation (PP 33/2026, said to take effect 16 January 2027) is reported by the press and could not be read on an official source | 2026-12-11 |
| GDPR | Regulation (EU) 2016/679 | none: `docs/privacy/` is written against it | eur-lex.europa.eu; the European Parliament's legislative observatory for proposals | The Digital Omnibus is a proposal | 2026-12-11 |
| EU Cyber Resilience Act | not applicable: the owner stated on 11 December 2026 that the product is not sold on the EU market | none | eur-lex.europa.eu (Regulation (EU) 2024/2847) | Applies in full from 11 December 2027. **Read again before any sale into the EU** | 2026-12-11 |

The product's own tables (`riftscope_*.json` in the same folder) are not a publisher's and have no source to watch. Each names the edition it was written for (`written_for`); a new edition of that standard needs a new version of the table, written by a person.

## 2. Feeds

Data that changes daily and arrives through the Update Server, online or in an offline bundle. The watch here is for a change of **format or model**, not of content.

| Feed | In use | Read by | Primary source | Known ahead | Last read |
|---|---|---|---|---|---|
| CISA Known Exploited Vulnerabilities | Catalogue schema of 2 September 2026 (adds `forensicTriage`; BOD 26-04 replaces BOD 22-01) | `api/app/exploitation.py`; packed by the Update Server | cisa.gov/known-exploited-vulnerabilities-catalog and its JSON schema | `forensicTriage` is tolerated and not stored | 2026-12-12 |
| EPSS | Model v5 (v2026.06.15), publishing since 15 June 2026 | `api/app/exploitation.py`, `api/app/scanning/cve_feed.py`; packed by the Update Server | first.org/epss/data, api.first.org/epss | A new model version moves every score on its first day: a finding keeps the score, model version and day it was rated with | 2026-12-12 |
| NVD (CVE) | API 2.0 | `api/app/scanning/cve_feed.py`; packed by the Update Server | nvd.nist.gov/developers | None seen | 2026-12-11 |

## 3. When a standard changes

The rule of the programme: **data and configuration change, the engine does not.** Where that is not yet true, the last column of the table below says so, and the matrix row named is where the gap is tracked.

| What changed | What is done | Where the engine would still need a change |
|---|---|---|
| A new edition of a list or catalogue the registry holds (Top 10 lists, CWE, ATT&CK, ASVS, WSTG, controls of a framework) | A new file beside the old one in `api/app/standards/`, written from the publisher's own files with the source, its SHA-256 where a file was read, and the day. Between releases the same file reaches an installation as data: a release of the Update Server's signed `taxonomy` package, online or in a bundle carried to an air-gapped installation, which RiftScope holds to its index and reads with its own readers before putting it in use (`api/app/offline/standards_package.py`). The old file stays: stored findings keep the edition they were issued under (`docs/adr/0014-traceability.md`). The product's own tables that were `written_for` the old edition get a new version. The snapshot test of the registry says which answers moved | New cases of a testing guide need their titles written in both report languages (`api/app/reporting/methodology_text.py`) before a report can print them |
| A new CVSS version | Not data today: a scoring module per version, held to the publisher's examples | Matrix rows SC1 to SC4 |
| A feed's format or model | The Update Server's reader and the product's reader are changed together; a finding already stored keeps what it was rated with | Both readers are code |
| A report or export format (SARIF, CycloneDX) | A new schema file and a new writer version beside the old; the old is kept as `docs/deprecation-policy.md` says | The writer is code |
| A new edition of the table of test sources or of the CWE list, where delivered check entries name a case or a weakness | Each process holds the entries of the Nuclei release in use to the standards it reads, again whenever those change; a release whose entries no longer hold describes nothing (logged) and its results are filed under `nuclei.template` until the vendor publishes entries that hold | none |
| A law or a regulator's rule | Read in the regulator's own text, by a person; where its meaning is a legal question, the file's note says so and the owner's counsel is asked | none |

After any of these: the row above gets its new edition and day, the matrix's section 2 and the rows that cite the standard are updated, `CHANGELOG.md` says what a user will see, and the review is recorded in section 5.

A source that cannot be read (a licence wall, a site that refuses, a text that is sold) is never replaced by a guess: the row says what was read in its place, and the registry file's note says the same.

## 4. Schedule

| Review | Due by |
|---|---|
| 2027 Q1 | 2027-03-31 |
| 2027 Q2 | 2027-06-30 |
| 2027 Q3 | 2027-09-30 |
| 2027 Q4 | 2027-12-31 |
| 2028 Q1 | 2028-03-31 |
| 2028 Q2 | 2028-06-30 |
| 2028 Q3 | 2028-09-30 |
| 2028 Q4 | 2028-12-31 |
| 2029 Q1 | 2029-03-31 |
| 2029 Q2 | 2029-06-30 |
| 2029 Q3 | 2029-09-30 |
| 2029 Q4 | 2029-12-31 |

Dates already known that fall inside the schedule:

- **16 January 2027:** the reported effective day of Indonesia's PP 33/2026. Unverified; to be read on an official source at the first review.
- **11 December 2027:** the EU Cyber Resilience Act applies in full. Not applicable while the product is not sold in the EU.
- **After 2030 and after 2035:** NIST IR 8547's dates for quantum-vulnerable public-key cryptography. Outside the schedule. The product's own signatures can carry ML-DSA-65 beside Ed25519 (ADR 0030); what targets were seen to use is in the technical report's cryptographic inventory (ADR 0026).

## 5. Reviews done

| Day | By | Rows read | What was found | What was changed |
|---|---|---|---|---|
| 2026-12-11 | The standards audit (`docs/standards-gap-matrix.md`, section 2) | All of the task's list | CWE 5.0 with a new schema; ATT&CK v20.1; the LLM list renumbered in its 2026 edition; EPSS model v5; a new field in CISA's catalogue; NIST IR 8547 final; PCI DSS 11.4 not readable without the licence; PP 33/2026 not readable on an official source | The registry files of section 1 dated 11 and 12 December 2026 |
