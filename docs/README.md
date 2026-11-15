# RiftScope documentation

## Controlled documents

These three documents are the controlled documentation set for RiftScope. Each one exists in English (the source) and Indonesian.

| ID | Document | Readers | English (source) | Bahasa Indonesia | Version | Status | Classification |
|---|---|---|---|---|---|---|---|
| RS-TSD | Technical Specification Document | Engineers, architects, security reviewers, auditors | [tsd/TSD.en.md](tsd/TSD.en.md) | [tsd/TSD.id.md](tsd/TSD.id.md) | 0.9 | Draft for review | Confidential |
| RS-AM | Administrator Manual | Customer administrators, vendor support | [admin-manual/ADMIN-MANUAL.en.md](admin-manual/ADMIN-MANUAL.en.md) | [admin-manual/ADMIN-MANUAL.id.md](admin-manual/ADMIN-MANUAL.id.md) | 0.9 | Draft for review | Restricted |
| RS-UM | User Manual | Lead, Tester, Developer, Client viewer | [user-manual/USER-MANUAL.en.md](user-manual/USER-MANUAL.en.md) | [user-manual/USER-MANUAL.id.md](user-manual/USER-MANUAL.id.md) | 0.9 | Draft for review | Customer |

- **Documented build:** `AppTerrace/RiftScope` commit `8dd5ece` (2026-11-15). That is `814d332` plus two fixes made while the documents were written: disabling an account revokes its API tokens (`4a246de`), and enabling an account revokes any token it kept from before (`8dd5ece`). Later commits on this branch change only documentation, the README and one code comment.
- **Companion set:** the Update Server's US-TSD, US-AM and US-UM, under `docs/` in the UpdateServer repository. US-TSD §6 specifies the license, bundle and `/v1` formats that RiftScope consumes.
- **Rules:** [DOCUMENTATION-STANDARD.md](DOCUMENTATION-STANDARD.md) covers structure, evidence, identifiers, document control and the change process. [TRANSLATION-GUIDE.md](TRANSLATION-GUIDE.md) covers Indonesian translation and the glossary.

### How the documents can be audited

- **Document control.** Every document starts with its ID, version, status, documented commit, classification, owner, revision history and an approvals table. The table stays unsigned until review.
- **Evidence.** Every section ends with **Sources**: the files it was verified against at the documented commit.
- **Traceability.** RS-TSD Appendix A maps every requirement from the requirements document (`DEF` … `FND`, `NFR`, `AC-01`–`AC-16`) and the four invariants to the design, the code and the tests.
- **Open items.** Discrepancies and gaps found while writing are listed openly in each document, not hidden.
- **Verification record.** Each document's acceptance criteria are listed with their status. Criteria that need a live system or real users stay **Pending** until someone runs them: a clean-room install, a restore drill, an upgrade, a usability test, a TSD walkthrough.
- **Automated check.** `python3 tools/docs/check_docs.py` verifies the documents against the code:
  - every `RS_*` setting is documented;
  - the permission matrix equals `api/app/rbac.py`;
  - every requirement ID is traced;
  - the English and Indonesian versions match in structure;
  - cited files exist;
  - no secrets appear.

### Before approval

1. Run the technical, security and usability reviews named in each approvals table.
2. Run the Pending acceptance tests listed in each Verification record.
3. Resolve or accept each Open item.
4. Confirm the owners and classifications. Then sign, set version 1.0 and status *Approved*, and add a revision-history row.

## Other material in this folder

These files are working and reference documents. They are not part of the controlled set:

- `scan-flow.md`, `licensing.md`
- reviews: `REVIEW.md`, `review-2026-11-12.md`, `scanner-review-2026-11-13.md`
- `load-test-2026-11-13.md`, `pricing-benchmark.md`
- `legal/EULA-DRAFT.md`

---

## Ringkasan (Bahasa Indonesia)

Tiga dokumen terkendali RiftScope adalah:

- **Dokumen Spesifikasi Teknis** (RS-TSD)
- **Panduan Administrator** (RS-AM)
- **Panduan Pengguna** (RS-UM)

Masing-masing tersedia dalam bahasa Inggris (versi sumber, `*.en.md`) dan bahasa Indonesia (`*.id.md`), dengan struktur dan ID yang identik. Jika terdapat perbedaan penafsiran, versi bahasa Inggris yang berlaku.

Semua dokumen mendeskripsikan build commit `8dd5ece` dan berstatus *Draf untuk ditinjau*. Setiap dokumen memuat:

- lembar kendali dokumen;
- riwayat revisi dan tabel persetujuan;
- baris **Sources** (sumber verifikasi) di setiap bagian;
- butir terbuka (*open items*);
- catatan verifikasi berisi kriteria penerimaan dan statusnya.

Jalankan `python3 tools/docs/check_docs.py` dari root repositori untuk memeriksa kesesuaian dokumen dengan kode.

Sebelum disetujui, setiap dokumen perlu:

1. ditinjau oleh peninjau teknis, keamanan, dan kegunaan;
2. menjalankan uji yang masih berstatus *Tertunda* (misalnya instalasi bersih, latihan pemulihan cadangan, uji kegunaan);
3. menyelesaikan atau menerima setiap butir terbuka;
4. ditandatangani, lalu dinaikkan ke versi 1.0.
