# Translation guide: English → Indonesian

This guide governs the Indonesian versions of the controlled documents listed in [DOCUMENTATION-STANDARD.md](DOCUMENTATION-STANDARD.md). The same file is kept in the RiftScope and Update Server repositories.

The English file is the source. The Indonesian file is a faithful, complete translation, written as natural, formal Indonesian technical prose. It is not a word-for-word rendering. If the two versions differ, the English version prevails until the translation is corrected.

## 1. Parity rules (checked by `tools/docs/check_docs.py`)

- Same file name with `.id.md` in place of `.en.md`, in the same folder.
- Same heading structure: the same number of headings, the same numbering (`## 5.`, `### 5.2`, `## Appendix A.` → `## Lampiran A.`), in the same order.
- Every identifier is unchanged and appears the same number of times: `C-NN`, `IF-NN`, `SEC-NN`, `DEC-NN`, `LIM-NN`, `P-...`, `HC-NN`, `T-...`, `TS-NN`, `OI-NN`, `AC-...`, requirement IDs (`DEF-01`, `SRV-12` ...), document IDs (`RS-AM` ...).
- The same tables with the same number of rows and columns. The same number of fenced code blocks.
- Nothing added and nothing dropped. If you find an error in the English, fix the English too and keep both in step.
- When the English changes, update the Indonesian in the same pull request.

## 2. What stays exactly as in English

- Code, commands, file paths, settings and environment variables, routes, API fields, JSON/YAML, permission strings (`scans:create`), log text and error messages quoted from the product, and the content of code blocks. Translate only comments inside code blocks that the English author wrote, not product output.
- **UI labels in bold**. The product UI is in English, so keep the exact English label. On a label's first occurrence in each chapter you may add an Indonesian gloss in parentheses: **Check for updates** (Periksa pembaruan).
- Role names as shown in the product: Admin, Lead, Tester, Developer, Client viewer / `ClientViewer`; `admin`, `release_manager`, `content_publisher`, `license_admin`, `support`.
- Product names: RiftScope, Update Server (on first use: "Update Server (server pembaruan)"), RiftScope Definitions, Nuclei, ZAP, MobSF, Coolify, PostgreSQL, Docker Compose.
- Mermaid syntax and node IDs. Translate the human-readable labels inside quotes and keep the diagram valid.

## 3. Style

- Formal, standard Indonesian (bahasa baku, EYD V), with clear sentences in the active voice. Address the reader as "Anda".
- Headings in Indonesian. Use title-like noun phrases ("Pencadangan", "Memulihkan dari cadangan").
- Use the established Indonesian IT term when one exists. Keep the English term when Indonesian practitioners normally use it, with an Indonesian explanation on first use in each document.
- Procedure labels: **Siapa:**, **Kapan:**, **Sebelum memulai:**, **Langkah:**, **Verifikasi:**, **Jika gagal:**, **Pembatalan / rollback:**, **Sumber:**. Task labels: **Siapa yang dapat melakukan:**, **Sebelum memulai:**, **Hasil:**, **Jika terjadi masalah:**, **Sumber:**. Troubleshooting: **Gejala:**, **Penyebab:**, **Solusi:**, **Sumber:**. Callouts: `> **Peringatan:**`, `> **Catatan:**`.
- Dates: write them as in the English (ISO `2026-11-15`) in tables; "15 November 2026" in prose if needed.

## 4. Front matter (Indonesian version)

- Title: Indonesian title with the English title in parentheses, e.g. `# Dokumen Spesifikasi Teknis RiftScope (Technical Specification Document, TSD)`.
- Field names: ID Dokumen, Judul, Produk, Build yang didokumentasikan, Versi dokumen, Status, Tanggal, Klasifikasi, Pemilik, Bahasa, Siklus tinjauan.
- Status: "Draf untuk ditinjau: belum disetujui".
- Language row: `Bahasa Indonesia, terjemahan dari <file>.en.md versi 0.9. Jika terdapat perbedaan penafsiran, versi bahasa Inggris yang berlaku.`
- Revision history → **Riwayat revisi**; Approvals → **Persetujuan** (Disusun oleh / Tinjauan teknis / Tinjauan keamanan or Tinjauan kegunaan / Disetujui oleh; columns Peran, Nama, Tanda tangan, Tanggal). Contents → **Daftar isi**.
- Classification values: Confidential → Rahasia; Restricted → Terbatas; Internal → Internal; Customer → Pelanggan.

## 5. Glossary (use these renderings consistently)

| English | Indonesian |
|---|---|
| Technical Specification Document | Dokumen Spesifikasi Teknis |
| User Manual | Panduan Pengguna |
| Administrator Manual | Panduan Administrator |
| Appendix | Lampiran |
| Open item | Butir terbuka |
| Verification record | Catatan verifikasi |
| Acceptance criteria | Kriteria penerimaan |
| Known limitation | Keterbatasan yang diketahui |
| Design decision | Keputusan desain |
| Requirements traceability matrix | Matriks ketertelusuran persyaratan |
| Requirement | Persyaratan |
| Implemented / Partially implemented / Not implemented | Diimplementasikan / Diimplementasikan sebagian / Belum diimplementasikan |
| Passed / Pending / Failed | Lulus / Tertunda / Gagal |
| Threat model | Model ancaman |
| Trust boundary | Batas kepercayaan |
| Security control | Kontrol keamanan |
| Invariant (non-negotiable) | Invarian (prinsip yang tidak dapat ditawar) |
| Authorized (target / use) | Berizin / yang telah diotorisasi |
| Penetration testing | Uji penetrasi (penetration testing) |
| Security assessment | Asesmen keamanan |
| Scan / to scan / scanner | Pemindaian / memindai / pemindai |
| Target | Target |
| Scope (testing scope) | Ruang lingkup pengujian (scope) |
| Scope (of this document) | Ruang lingkup |
| Out of scope | Di luar ruang lingkup |
| Rules of Engagement (RoE) | Rules of Engagement (RoE), aturan pelaksanaan pengujian |
| Ownership verification | Verifikasi kepemilikan |
| Egress proxy | Proxy keluar (egress proxy) |
| Finding | Temuan |
| Severity | Tingkat keparahan |
| Vulnerability | Kerentanan |
| Evidence | Bukti |
| Triage | Triase |
| Suppression (rule) | Supresi (aturan supresi) |
| Risk acceptance | Penerimaan risiko |
| False positive | Positif palsu (false positive) |
| Remediation | Remediasi |
| Retest | Uji ulang |
| Proposal (AI) | Usulan |
| Approve / approval | Menyetujui / persetujuan |
| Report | Laporan |
| Project | Proyek |
| Organization | Organisasi |
| Role / permission | Peran / izin (permission) |
| Role-based access control (RBAC) | Kontrol akses berbasis peran (RBAC) |
| Audit log | Log audit |
| Hash-chained, append-only | Berantai hash, hanya-tambah (append-only) |
| Sign in / sign out | Masuk / keluar |
| Password | Kata sandi |
| Account lockout | Penguncian akun |
| Session | Sesi |
| API token | Token API |
| Single sign-on (SSO) | Single sign-on (SSO) |
| License / license key | Lisensi / kunci lisensi |
| Activation / activation request / activation key | Aktivasi / permintaan aktivasi / kunci aktivasi |
| Edition | Edisi |
| Seat | Seat (kuota pengguna) |
| Add-on | Add-on (modul tambahan) |
| Update subscription | Langganan pembaruan |
| Entitlement | Hak penggunaan (entitlement) |
| Definitions (scan content) | Definisi (konten pemindaian) |
| Package / release / channel | Paket / rilis / kanal |
| Publish / promote / revoke / revocation | Menerbitkan / mempromosikan / mencabut / pencabutan |
| Dry run | Uji coba (dry run) |
| Validator | Validator |
| Bundle (offline bundle) | Bundel (bundel luring) |
| Offline / online | Luring (offline) / daring (online) |
| Air-gapped | Terisolasi penuh dari jaringan (air-gapped) |
| Signing key / signature | Kunci penandatanganan / tanda tangan digital |
| Public key / private key | Kunci publik / kunci privat |
| Verify | Memverifikasi |
| Instance | Instans |
| Customer | Pelanggan |
| Catalog | Katalog |
| Deployment / deploy | Penerapan (deployment) / menerapkan |
| Install / installation | Memasang / instalasi |
| Configure / configuration / setting | Mengonfigurasi / konfigurasi / pengaturan |
| Environment variable | Variabel lingkungan (environment variable) |
| Default (value) | Nilai bawaan (default) |
| Required in production | Wajib di produksi |
| Backup / restore | Pencadangan, cadangan / pemulihan, memulihkan |
| Upgrade | Pemutakhiran (upgrade) |
| Migration | Migrasi |
| Rollback | Rollback (pengembalian ke versi sebelumnya) |
| Troubleshooting | Pemecahan masalah |
| Hardening | Penguatan keamanan (hardening) |
| Health check | Pemeriksaan kesehatan (health check) |
| Monitoring | Pemantauan |
| Worker | Worker (proses latar) |
| Queue | Antrean |
| Schedule | Jadwal |
| Kill switch | Kill switch (penghenti darurat) |
| Dashboard | Dasbor |
| Mobile app analysis | Analisis aplikasi seluler |
| Decompile | Dekompilasi |
| Notification | Notifikasi |
| Issue tracker | Pelacak isu (issue tracker) |
| Reverse proxy | Reverse proxy |
| Database | Basis data |
| Server | Server |
| Command line | Baris perintah |
| Procedure / task / step | Prosedur / tugas / langkah |
| Prerequisites | Prasyarat |
| Warning / note | Peringatan / catatan |
