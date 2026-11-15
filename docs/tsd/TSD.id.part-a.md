# Dokumen Spesifikasi Teknis RiftScope (Technical Specification Document, TSD)

| Bidang | Nilai |
|---|---|
| ID Dokumen | RS-TSD |
| Judul | Dokumen Spesifikasi Teknis RiftScope |
| Produk | RiftScope |
| Build yang didokumentasikan | `AppTerrace/RiftScope` commit `814d332` (2026-11-14) |
| Versi dokumen | 0.9 |
| Status | Draf untuk ditinjau: belum disetujui |
| Tanggal | 2026-11-15 |
| Klasifikasi | Rahasia: engineering, peninjau keamanan, dan auditor |
| Pemilik | Kepala engineering (akan dikonfirmasi) |
| Bahasa | Bahasa Indonesia, terjemahan dari `TSD.en.md` versi 0.9. Jika terdapat perbedaan penafsiran, versi bahasa Inggris yang berlaku. |
| Siklus tinjauan | Pada setiap rilis yang mengubah perilaku yang didokumentasikan, dan sekurang-kurangnya setiap enam bulan |

## Riwayat revisi

| Versi | Tanggal | Penulis | Perubahan |
|---|---|---|---|
| 0.9 | 2026-11-15 | Disusun dengan bantuan AI (Claude Code), menunggu tinjauan manusia | Draf lengkap pertama, diverifikasi terhadap commit `814d332` |

## Persetujuan

| Peran | Nama | Tanda tangan | Tanggal |
|---|---|---|---|
| Disusun oleh | | | |
| Tinjauan teknis | | | |
| Tinjauan keamanan | | | |
| Disetujui oleh | | | |

## Daftar isi

1. Pendahuluan
2. Gambaran umum sistem
3. Arsitektur
4. Perilaku saat runtime
5. Desain data
6. Antarmuka
7. Desain keamanan
8. Desain non-fungsional
9. Keputusan desain
10. Keterbatasan yang diketahui dan pekerjaan terencana
Lampiran A. Matriks ketertelusuran persyaratan
Lampiran B. Glosarium
Lampiran C. Butir terbuka dan ketidaksesuaian
Lampiran D. Catatan verifikasi

## 1. Pendahuluan

### 1.1 Tujuan

Dokumen ini menetapkan bagaimana RiftScope dibangun dan apa alasannya. Dokumen ini menjelaskan struktur sistem, perilakunya saat runtime, datanya, antarmukanya, desain keamanannya, serta keputusan yang mendasari semuanya, pada satu build yang didokumentasikan. Dokumen ini adalah acuan teknis untuk menilai perubahan engineering, tinjauan keamanan, dan audit.

RiftScope adalah platform web on-premises untuk uji penetrasi (penetration testing) dan asesmen keamanan yang **berizin**. RiftScope dapat berjalan dalam kondisi terisolasi penuh dari jaringan (air-gapped). Pekerjaan dikendalikan oleh penguji manusia; mesin pemindai yang deterministik dan lapisan AI yang opsional hanya membantu.

**Sumber:** `README.md`, `deploy/README.md`

### 1.2 Pembaca sasaran

| Pembaca | Menggunakan dokumen ini untuk |
|---|---|
| Engineer dan arsitek | Memahami komponen, alur, dan kontrak sebelum mengubahnya |
| Peninjau keamanan | Menemukan setiap kontrol di dalam kode dan menilai apakah kontrol itu berfungsi |
| Auditor | Menelusuri setiap pernyataan ke kode sumber dan ke uji otomatis |
| Dukungan vendor | Memahami perilaku di balik laporan pelanggan |

Administrator yang memasang dan mengoperasikan RiftScope menggunakan Panduan Administrator (RS-AM). Pengguna akhir menggunakan Panduan Pengguna (RS-UM). Dokumen ini tidak mengulang prosedur atau panduan tugas.

**Sumber:** `README.md`

### 1.3 Ruang lingkup

**Dalam ruang lingkup.** Produk RiftScope di repositori `AppTerrace/RiftScope` pada build yang didokumentasikan:

- API dan eksekutor pemindaian (`api/app/`), yang dijalankan sebagai layanan `api` dan `worker`;
- aplikasi web (`web/`);
- skema PostgreSQL beserta migrasinya (`api/alembic/`);
- berkas penerapan (`compose.yaml`, `docker-compose.override.yml`, `deploy/`);
- setiap antarmuka yang disediakan atau digunakan RiftScope, termasuk apa yang diterimanya dari Update Server (server pembaruan) milik vendor.

**Di luar ruang lingkup.**

- Detail internal RiftScope Update Server. Detail tersebut ditetapkan dalam US-TSD (repositori UpdateServer, `docs/tsd/TSD.en.md`). Dokumen ini hanya menjelaskan apa yang dikirim, diterima, diverifikasi, dan ditolak RiftScope.
- Detail internal program pihak ketiga yang dijalankan atau dipanggil RiftScope: MobSF, Nuclei, ZAP, jadx, apktool, Chromium, PostgreSQL, nginx, penyedia identitas, dan server model AI.
- Infrastruktur milik pelanggan sendiri (firewall host, reverse proxy, cadangan), kecuali bila RiftScope bergantung padanya.
- Referensi konfigurasi lengkap serta matriks peran/izin. Keduanya ada di RS-AM §5.2 dan RS-AM §6.1. Dokumen ini menjelaskan desain konfigurasi dan titik penegakannya.

Bagian 1 sampai 6 dokumen ini menjelaskan struktur, perilaku, data, dan antarmuka. Bagian 7 sampai 10 membahas desain keamanan, desain non-fungsional, keputusan desain, dan keterbatasan yang diketahui. Lampiran A menelusuri persyaratan ke desain.

**Sumber:** `README.md`, `compose.yaml`, `api/app/main.py`, `web/package.json`

### 1.4 Build yang didokumentasikan dan metode verifikasi

**Build yang didokumentasikan.** `AppTerrace/RiftScope` commit `814d332` ("Merge pull request #62", 2026-11-14 19:44 +0700). Checkout yang digunakan adalah branch `claude/jolly-bohr-bkk78o`, yang identik dengan `main` pada commit tersebut.

**Metode.** Setiap pernyataan dalam dokumen ini diperiksa secara manual (desk check) terhadap kode sumber pada commit `814d332`:

1. Kode adalah sumber kebenaran. README, catatan tinjauan, dan dokumen persyaratan dibaca untuk konteks, dan setiap fakta yang diambil darinya dikonfirmasi di dalam kode sebelum dituliskan. Jika suatu dokumen dan kode tidak sesuai, dokumen ini menjelaskan kode dan mencatat perbedaannya sebagai butir terbuka (`OI-NN`, Lampiran C).
2. Tabel referensi dihasilkan dari kode sumber dengan skrip baca-saja, bukan disalin dengan tangan:
   - tabel entitas (§5.1) dari `api/app/models.py` dengan penelusuran `ast` Python (37 kelas yang dipetakan, 37 tabel);
   - tabel kelompok rute (§6.1) dari `api/app/routers/*.py` dan `api/app/main.py` dengan penelusuran `ast` (25 router, 188 rute) yang menelusuri dependensi izin setiap rute;
   - tabel kontainer (§3.1) dari berkas compose;
   - versi pustaka (§3.5) dari `api/pyproject.toml`, `api/uv.lock`, `web/package.json`, `web/pnpm-lock.yaml`, dan Dockerfile.
3. Nama uji yang dikutip sebagai bukti (§2.3) dipastikan ada dengan `grep` di `api/tests/` (85 modul uji, 1.728 fungsi uji).
4. Tidak ada yang dieksekusi terhadap sistem yang berjalan. Tidak ada kontainer yang dibangun atau dijalankan, tidak ada rangkaian uji yang dijalankan, dan tidak ada panggilan jaringan yang dilakukan. Oleh karena itu, pernyataan tentang perilaku saat runtime bertumpu pada pembacaan kode. Perilaku yang menurut catatan repositori sendiri belum pernah diuji terhadap layanan eksternal yang sebenarnya dicantumkan dalam OI-15.

Catatan verifikasi (Lampiran D) menyatakan kriteria penerimaan mana yang diperiksa dengan cara ini dan mana yang memerlukan lingkungan yang berjalan.

**Sumber:** `api/app/models.py`, `api/app/routers/`, `api/app/main.py`, `api/tests/`, `api/pyproject.toml`, `api/uv.lock`, `web/package.json`

### 1.5 Konvensi dan pengenal

Kode, jalur (path), pengaturan, rute, izin, dan perintah ditulis dalam backtick (`RS_SECRET_KEY`, `/api/scans/{scan_id}/approve`, `scans:run`). Pengaturan disebut dengan nama variabel lingkungannya (environment variable); setiap pengaturan berprefiks `RS_` (`api/app/config.py`, `Settings`). Rujukan bagian di dalam dokumen ini menggunakan "§" dan nomor bagian. Rujukan ke dokumen lain menggunakan ID dokumen dan bagian (misalnya "RS-AM §6").

Pengenal bersifat stabil: sebuah ID tidak pernah dinomori ulang atau digunakan kembali. ID ditempatkan di awal judul atau baris tabel yang mendefinisikannya.

| Prefiks | Arti | Didefinisikan di | Contoh |
|---|---|---|---|
| `C-NN` | Kontainer (`C-01` sampai `C-05`, satu per layanan dalam `compose.yaml`) atau komponen backend utama (`C-06` dan seterusnya) | §3.1, §3.2 | `C-03 worker` |
| `IF-NN` | Antarmuka: kelompok rute REST API, sistem eksternal, atau format berkas | §6 | `IF-37 Berkas lisensi` |
| `SEC-NN` | Kontrol keamanan, tercantum dalam register kontrol keamanan | §7.8 | |
| `DEC-NN` | Keputusan desain | §9 | |
| `LIM-NN` | Keterbatasan yang diketahui atau butir terencana | §10 | |
| `OI-NN` | Butir terbuka: ketidaksesuaian antarsumber, pernyataan yang belum terverifikasi, kekurangan pada produk, atau pertanyaan untuk pemilik | Lampiran C | |
| `AC-TSD-NN` | Kriteria penerimaan untuk dokumen ini | Lampiran D | |
| ID persyaratan | Persyaratan dari dokumen persyaratan (§1.6), ditulis `<AREA>-NN` dengan prioritas M (must, wajib), S (should, sebaiknya), atau C (could, boleh). Nomor bagian di sini adalah nomor bagian dokumen persyaratan tersebut. Area RiftScope (§7 dokumen itu): `DEF` format definisi, `PKG` paket, versi, dan penandatanganan, `UPD` agen pembaruan, `ACT` aktivasi, rollback, dan pemindaian, `LIC` lisensi dan hak penggunaan (entitlement), `OVR` konfigurasi operator dan penimpaan (override), `OFF` luring (offline) dan air-gapped, `UI` antarmuka pengguna, `AUD` asal-usul (provenance), audit, dan notifikasi, `FND` kesinambungan temuan. Area Update Server (§8 dokumen itu): `SRV`. Kedua sistem (§9 dokumen itu): `NFR` non-fungsional | Lampiran A | `UPD-03` |

ID dari dokumen lain (prosedur `P-…`, butir penguatan keamanan `HC-…`, tugas `T-…`, entri pemecahan masalah `TS-…`) selalu ditulis bersama ID dokumennya, misalnya "RS-AM P-OPS-03".

**Sumber:** `api/app/config.py`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md`

### 1.6 Dokumen terkait

| ID atau nama | Judul | Lokasi | Hubungan |
|---|---|---|---|
| RS-AM | Panduan Administrator RiftScope | [RS-AM](../admin-manual/ADMIN-MANUAL.en.md) | Cara memasang, mengonfigurasi, mengamankan, mengoperasikan, dan memulihkan RiftScope. Memuat referensi konfigurasi (§5.2) dan matriks peran/izin (§6.1) |
| RS-UM | Panduan Pengguna RiftScope | [RS-UM](../user-manual/USER-MANUAL.en.md) | Cara setiap peran menyelesaikan tugasnya |
| US-TSD | Dokumen Spesifikasi Teknis Update Server | Repositori UpdateServer, `docs/tsd/TSD.en.md` | Otoritatif untuk apa yang dihasilkan Update Server: lisensi, kunci lisensi, permintaan dan kunci aktivasi, manifes paket, katalog, bundel v1/v2, serta API instans `/v1` (US-TSD §6) |
| Dokumen persyaratan | RiftScope Definitions & Update Service — Requirements, versi 0.2 (2026-11-12, draf) | Repositori UpdateServer, `UpdateServer/docs/requirements/scan-definitions-and-updates.md` | Sumber ID persyaratan yang ditelusuri di Lampiran A. §3 dokumen itu menjelaskan build RiftScope yang lebih lama (lihat OI-11) |
| README | README RiftScope | [`README.md`](../../README.md) | Gambaran produk, invarian, ringkasan lisensi, catatan fitur |
| README penerapan | RiftScope on-prem and air-gapped deployment | [`deploy/README.md`](../../deploy/README.md) | Jalur penerapan (deployment), kepercayaan kunci, bundel, worker (proses latar), dan postur jaringan |
| Kontrak lisensi | Licensing | [`docs/licensing.md`](../licensing.md) | Edisi, fitur, batas, format berkas dan kunci lisensi, aktivasi |
| Alur pemindaian | How a web scan flows | [`docs/scan-flow.md`](../scan-flow.md) | Status pemindaian, tahap eksekusi, dan pemantauan, disusun dari kode |
| Catatan tinjauan | Tinjauan November 2026 | [`docs/REVIEW.md`](../REVIEW.md), [`docs/review-2026-11-12.md`](../review-2026-11-12.md), [`docs/scanner-review-2026-11-13.md`](../scanner-review-2026-11-13.md) | Temuan dan perbaikan; hanya sebagai konteks, sebagian sudah tidak berlaku (lihat OI-10) |

**Sumber:** `README.md`, `deploy/README.md`, `docs/licensing.md`, `docs/scan-flow.md`, `docs/REVIEW.md`

## 2. Gambaran umum sistem

### 2.1 Ringkasan produk

RiftScope mendukung tim asesmen sejak otorisasi hingga penutupan:

| Kemampuan | Yang dilakukan sistem | Kode utama |
|---|---|---|
| Proyek dan target | Sebuah proyek (sebelumnya "engagement") dimiliki oleh satu organisasi dan memuat dokumen Rules of Engagement (RoE), yaitu aturan pelaksanaan pengujian, jendela otorisasi, serta target: aplikasi web, API, host, dan aplikasi seluler | `api/app/routers/projects.py`, `api/app/routers/targets.py` |
| Otorisasi target | Kepemilikan dibuktikan per target melalui record DNS TXT, token `/.well-known`, atau surat bertanda tangan yang disetujui oleh orang kedua. Gerbang keras (hard gate) menolak semua lalu lintas ke target yang tidak sekaligus terverifikasi, berstatus ready, dan berada di dalam jendela aktif yang didukung RoE | `api/app/verification.py`, `api/app/gate.py` |
| Pemindaian | Mesin yang deterministik dan tidak merusak (non-destructive): pemeriksaan bawaan, crawl opsional, serta mesin eksternal Nuclei dan ZAP. Setiap pemindaian adalah rencana yang disetujui oleh seseorang. Semua lalu lintas melewati kebijakan lalu lintas keluar (egress policy); mesin eksternal melewati proxy ruang lingkup (scope proxy) di dalam proses | `api/app/scanning/` |
| Temuan | Temuan yang dinormalisasi dan dideduplikasi, dengan triase, remediasi, uji ulang, penerimaan risiko, aturan positif palsu (false positive), dan pemetaan kepatuhan | `api/app/routers/findings.py`, `api/app/triage.py`, `api/app/suppressions.py`, `api/app/compliance.py` |
| Analisis aplikasi seluler (APK) | Analisis statis APK yang diunggah di dalam permintaan, lalu MobSF, dekompilasi, dan tinjauan kode oleh AI yang opsional sebagai pekerjaan latar. Tidak ada yang dipasang, dijalankan, atau dikirim ke backend aplikasi | `api/app/apk/` |
| Bantuan AI | Tujuh agen yang hanya mengusulkan (propose-only). Seseorang menyetujui setiap usulan sebelum ada yang berubah; AI tidak pernah mengirim lalu lintas ke target | `api/app/ai/` |
| Pelaporan | Laporan eksekutif, teknis, tracker, delta, dan penutupan dalam format PDF, DOCX, SARIF, JSON, CSV, XLSX, dan Jira, dari satu set data | `api/app/reporting/` |
| Lisensi dan definisi | Berkas dan kunci lisensi bertanda tangan Ed25519 yang diverifikasi secara luring; bundel dan paket definisi (konten pemindaian) yang diimpor dari berkas atau, atas permintaan, dari Update Server vendor | `api/app/entitlements.py`, `api/app/offline/` |
| Notifikasi dan pelacak isu (issue tracker) | Kanal webhook dan email; sinkronisasi Jira dan GitHub Issues | `api/app/notify.py`, `api/app/trackers/` |
| Tata kelola | Lima peran dengan matriks izin di sisi server, pembatasan cakupan organisasi untuk client viewer, log audit berantai hash yang hanya-tambah (append-only), dan token API pribadi yang tidak pernah dapat menyetujui | `api/app/rbac.py`, `api/app/scoping.py`, `api/app/audit.py`, `api/app/api_tokens.py` |

Produk dijual per edisi (Community, Standard, Professional, Enterprise). Tanpa lisensi yang berlaku, instalasi berjalan sebagai Community. Kontrol keselamatan dan proses masuk tidak pernah dibatasi oleh lisensi (§4.9).

**Sumber:** `README.md`, `docs/licensing.md`, `api/app/enums.py` (`TargetType`, `ReportKind`, `ReportFormat`), `api/app/ai/agents/__init__.py` (`REGISTRY`), `api/app/entitlements.py`

### 2.2 Konteks sistem

```mermaid
flowchart LR
    people(["Pengguna di browser<br/>Admin, Lead, Tester,<br/>Developer, ClientViewer"])
    ci(["Pipeline CI<br/>token API"])
    subgraph rs["Instalasi RiftScope"]
        web["C-05 web<br/>nginx dan SPA"]
        api["C-02 api"]
        worker["C-03 worker"]
        db[("C-01 db")]
        mobsf["C-04 mobsf"]
    end
    targets(["Target pemindaian berizin"])
    us(["Update Server vendor"])
    idp(["Penyedia identitas OIDC"])
    smtp(["Relay SMTP"])
    hooks(["Penerima webhook"])
    trk(["GitHub Issues dan Jira"])
    llm(["Endpoint model AI<br/>opsional"])
    dns(["Resolver DNS"])
    people -- "HTTPS" --> web
    ci -- "HTTPS /api" --> web
    web -- "/api" --> api
    api --> db
    worker --> db
    api --> mobsf
    worker --> mobsf
    worker -- "IF-35 pemindaian" --> targets
    api -- "IF-35 uji ulang, uji login,<br/>pemeriksaan well-known" --> targets
    api -- "IF-26 atas permintaan" --> us
    worker -- "IF-26 mode otomatis" --> us
    api -- "IF-27" --> idp
    people -. "IF-27 pengalihan masuk" .-> idp
    api -- "IF-28" --> smtp
    api -- "IF-29" --> hooks
    api -- "IF-30, IF-31" --> trk
    api -- "IF-33, IF-34" --> llm
    worker -- "IF-33, IF-34 tinjauan APK" --> llm
    api -- "IF-36" --> dns
    worker -- "IF-36" --> dns
```

Diagram ini menunjukkan lima kontainer RiftScope di dalam batas instalasi, orang dan pipeline yang menggunakannya melalui C-05, serta sistem eksternal yang dihubungi setiap kontainer, yang diberi label sesuai ID antarmukanya.

Diagram ini menggambarkan tata letak `compose.yaml` di root, tempat pemindaian berjalan di C-03. Dalam tata letak Coolify dan luring tidak ada C-03: C-02 mengeksekusi pemindaian dan membuat setiap koneksi yang ditunjukkan untuk C-03 (§3.4). Setiap sistem eksternal selain target pemindaian bersifat opsional; masing-masing hanya dihubungi bila dikonfigurasi (§6.2). Dengan `RS_AIR_GAPPED=true`, RiftScope tidak pernah menghubungi Update Server atau model yang di-hosting; integrasi yang dikonfigurasi di jaringan internal (penyedia identitas, relay SMTP, webhook, Jira, model self-hosted) tetap berfungsi.

| Hubungan | Arah | Dimulai oleh | Antarmuka |
|---|---|---|---|
| Pengguna dan CI ke RiftScope | HTTP(S) masuk ke C-05, diteruskan ke C-02 di bawah `/api` | Tindakan pengguna, pipeline | IF-01 sampai IF-25 |
| Lalu lintas pemindaian dan uji ulang | HTTP(S) keluar dan handshake TLS ke host dan port milik target itu sendiri | Pemindaian yang disetujui, uji ulang, uji login, pemeriksaan kepemilikan | IF-35 |
| Update Server vendor | HTTPS keluar ke `RS_UPDATE_SERVER_URL` | Administrator, atau mode otomatis setelah administrator mengaktifkannya | IF-26 |
| Penyedia identitas | Pengalihan browser, ditambah penemuan (discovery) dan penukaran kode di sisi server | Pengguna yang memilih SSO | IF-27 |
| Notifikasi dan pelacak isu | SMTP dan HTTPS keluar | Peristiwa, pengajuan isu, sinkronisasi per jam | IF-28 sampai IF-31 |
| Model AI | HTTP(S) keluar ke model yang dikonfigurasi | Seseorang yang meminta usulan, atau tahap tinjauan APK | IF-33, IF-34 |
| MobSF | HTTP di jaringan internal `mobsf` | Pekerjaan (job) analisis mendalam APK | IF-32 |

**Sumber:** `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/app/offline/online.py`, `api/app/offline/agent.py`, `api/app/scanning/retest.py` (`launch_retest`), `api/app/routers/targets.py`, `api/app/apk/pipeline.py`, `api/app/notify.py`, `api/app/trackers/service.py`, `api/app/routers/oidc.py`

### 2.3 Invarian yang tidak dapat ditawar

README menyatakan empat invarian (prinsip yang tidak dapat ditawar) yang "berlaku di setiap fase pembangunan". Setiap subbagian di bawah ini memuat mekanisme yang menegakkan satu invarian, lokasinya di dalam kode, dan uji otomatis di `api/tests/` yang gagal jika mekanisme itu rusak. Nama uji ditulis `<file>::<function>`. Setiap nama dipastikan ada dengan `grep` pada commit `814d332`.

#### 2.3.1 Invarian 1: hanya target berizin

> "Kepemilikan diverifikasi dan RoE yang ditandatangani tersimpan sebelum tindakan apa pun dapat dilakukan terhadap target."

| Mekanisme | Lokasi dalam kode | Uji yang gagal jika mekanisme rusak |
|---|---|---|
| Kepemilikan dibuktikan per target: record TXT di `_riftscope.<hostname>`, token di `/.well-known/riftscope-challenge.txt`, atau surat bertanda tangan. Surat hanya dapat disetujui oleh orang yang tidak mengunggahnya dan tidak mendaftarkan target mana pun yang dicakupnya, dan tidak pernah oleh token API | `api/app/verification.py` (`check_dns_txt`, `check_well_known`, `HttpxFetcher`); `api/app/routers/targets.py` (`approve_letter`, `_require_independent_reviewer`) | `test_verification.py::test_dns_verification_fails_without_record`, `test_verification.py::test_well_known_wrong_token_fails`, `test_verification.py::test_letter_flow_with_four_eyes`, `test_verification.py::test_letter_uploader_cannot_approve_their_own_upload`, `test_verification.py::test_shared_letter_uses_the_same_four_eyes_rule`, `test_verification.py::test_well_known_route_refuses_an_internal_target` |
| Basis data menolak target `ready` yang tidak `verified` (`ck_target_ready_verified`), target terverifikasi tanpa bukti (`ck_target_verified_evidence`), proyek `active` tanpa dokumen RoE (`ck_project_active_has_roe`), serta jendela yang tidak berakhir setelah waktu mulainya (`ck_project_window_order`). API juga mewajibkan penanda tangan dan tanggal RoE sebelum aktivasi | `api/app/models.py` (argumen tabel `Target`, `Project`); `api/app/routers/projects.py` (`activate_project`); `api/app/routers/targets.py` (`revoke_verification` menurunkan target ke `draft` terlebih dahulu) | `test_verification.py::test_ready_requires_verified`, `test_verification.py::test_mark_ready_then_revoke_drops_out_of_ready`, `test_projects.py::test_activation_requires_roe_and_signer`, `test_projects.py::test_window_must_end_after_start` (semuanya melalui API; lihat OI-06) |
| Gerbang: sebuah target dapat ditindaklanjuti (actionable) hanya jika berstatus `ready` dan `verified`, serta proyeknya `active`, memiliki dokumen RoE, dan waktu saat ini berada di dalam jendelanya. Target aplikasi seluler tidak pernah dapat ditindaklanjuti | `api/app/gate.py` (`evaluate_target`, `assert_actionable`, `MOBILE_APP_REASON`) | `test_gate.py::test_unverified_target_is_blocked`, `test_gate.py::test_verified_but_not_ready_is_blocked`, `test_gate.py::test_window_not_yet_open_is_blocked`, `test_gate.py::test_window_closed_is_blocked`, `test_gate.py::test_closed_project_blocks_even_a_ready_target`, `test_apk_api.py::test_a_mobile_app_target_is_never_scanned_or_verified` |
| Gerbang ditanyai di setiap titik tempat lalu lintas dapat dimulai atau berlanjut: saat pemindaian direncanakan, disetujui, dan dimulai, pada setiap polling eksekutor selama pemindaian berjalan, sebelum uji ulang, uji login, atau preflight, saat jadwal terpicu, dan saat planner AI menyusun rencana | `api/app/routers/scans.py` (`plan_scan`, `approve_scan`); `api/app/scanning/dispatch.py` (`_start_refusal`, `enforce_gate`, `sync_signals`); `api/app/routers/findings.py` (`retest_finding_endpoint`); `api/app/scanning/retest.py`; `api/app/routers/targets.py` (`test_target_auth`, `preflight`); `api/app/scanning/schedules.py`; `api/app/ai/agents/planner.py` | `test_scans.py::test_scan_blocked_when_target_not_actionable`, `test_scan_queue.py::test_a_queued_scan_is_blocked_if_the_gate_fails_when_it_starts`, `test_scan_queue.py::test_revoking_verification_ends_the_scan_running_on_that_target`, `test_scan_queue.py::test_the_executor_learns_of_a_withdrawal_made_by_another_process`, `test_review_flow.py::test_a_retest_is_not_started_when_the_gate_has_closed`, `test_scan_schedules.py::test_a_run_is_skipped_when_the_gate_fails`, `test_gate.py::test_preflight_blocks_unverified_target` |
| Menutup proyek, menggeser jendelanya, mencabut verifikasi, atau berakhirnya jendela menghentikan pemindaian yang sedang berjalan dalam satu kali polling eksekutor | `api/app/routers/projects.py` (`close_project` dan `update_project` memanggil `dispatch.enforce_gate`); `api/app/scanning/dispatch.py` (`sync_signals` menanyai gerbang lagi pada setiap polling); `api/app/scanning/runner.py` (`withdraw`) | `test_scan_queue.py::test_revoking_verification_ends_the_scan_running_on_that_target`, `test_scan_schedules.py::test_a_schedule_disables_itself_when_the_window_has_closed` |

#### 2.3.2 Invarian 2: AI mengusulkan, manusia menyetujui, mesin bertindak

> "AI tidak pernah mengirim lalu lintas ke target."

| Mekanisme | Lokasi dalam kode | Uji yang gagal jika mekanisme rusak |
|---|---|---|
| Agen hanya menghasilkan usulan. Usulan disimpan sebagai baris `ai_proposals` dengan status `pending`; tidak ada hal lain yang berubah | `api/app/ai/service.py` (`propose`); `api/app/ai/agents/base.py` (`Agent`) | `test_ai.py::test_triage_propose_redacts_and_approve_applies`, `test_ai.py::test_triage_reject_leaves_finding_untouched` |
| Usulan baru berlaku setelah disetujui oleh seseorang yang memiliki `ai:approve`. Token API ditolak (`HumanOnly`). Keputusan diambil satu kali, di bawah kunci baris (row lock), dan ditolak jika subjeknya berubah sejak usulan dibuat | `api/app/routers/ai.py` (rute approve, reject, promote); `api/app/ai/service.py` (`approve`, `_locked`, `_assert_fresh`); `api/app/deps.py` (`require_human`) | `test_ai.py::test_developer_can_propose_but_not_approve`, `test_ai_safety.py::test_a_proposal_can_only_be_decided_once`, `test_ai_safety.py::test_concurrent_approval_waits_for_the_lock`, `test_ai_safety.py::test_stale_false_positive_proposal_cannot_override_the_lifecycle`, `test_api_tokens.py::test_a_token_is_refused_on_every_human_only_route`, `test_api_tokens.py::test_human_only_routes_are_exactly_the_approval_and_grant_routes` |
| Menyetujui usulan planner membuat pemindaian berstatus `awaiting_approval`. Pemindaian itu sendiri tetap memerlukan persetujuan manusia yang terpisah dan melewati setiap gerbang di §4.3 | `api/app/ai/agents/planner.py` (`PlannerAgent.apply`) | `test_ai.py::test_planner_approve_creates_awaiting_scan` |
| Paket AI tidak memanggil kode apa pun yang mengirim lalu lintas ke target. Tidak ada modul di `api/app/ai/` yang mengimpor `app.scanning.transport`, `app.scanning.egress_proxy`, atau `app.scanning.engines` secara langsung; agen planner memuat `app.scanning.transport` hanya secara tidak langsung, melalui planner deterministik (`app.scanning.planner`), yang membaca konstanta darinya. Penyedia (provider) AI hanya memanggil endpoint model yang dikonfigurasi | `api/app/ai/providers/self_hosted.py`, `api/app/ai/providers/anthropic.py`, `api/app/ai/agents/planner.py` (pemeriksaan manual dengan `grep` atas impor) | Tidak ada. Tidak ada uji yang memastikan batas impor (OI-06, OI-RA-01) |
| Masukan model diredaksi: rahasia, kredensial target yang tersimpan, dan secara bawaan data pribadi disamarkan, serta konten target dipagari sebagai data | `api/app/ai/redaction.py`, `api/app/redaction.py`, `api/app/ai/prompts.py` | `test_ai_safety.py::test_stored_target_credentials_never_reach_a_model`, `test_ai.py::test_redaction_strips_secrets_and_pii`, `test_ai.py::test_data_boundary_fences_with_nonce` |
| Temuan tinjauan kode APK baru diajukan setelah disetujui; kode hasil dekompilasi dikirim ke model yang di-hosting hanya jika `RS_APK_REVIEW_HOSTED=true` atau seseorang memintanya | `api/app/ai/agents/apk_review.py`; `api/app/apk/pipeline.py` (`review_policy`) | `test_apk_deep.py::test_approving_a_review_files_its_findings_with_the_app`, `test_apk_deep.py::test_code_is_not_sent_to_a_hosted_model_unasked` |

#### 2.3.3 Invarian 3: tidak merusak secara bawaan

> "Pengujian yang mengubah data dan pengujian brute-force memerlukan persetujuan eksplisit (opt-in) yang diotorisasi secara terpisah."

| Mekanisme | Lokasi dalam kode | Uji yang gagal jika mekanisme rusak |
|---|---|---|
| Klien bawaan hanya mengirim `GET`, `HEAD`, dan `OPTIONS`. `POST`, `PUT`, `DELETE`, dan `PATCH` hanya diizinkan bila konteks egress membawa otorisasi destruktif; metode lain memicu `NonDestructiveViolation` | `api/app/scanning/transport.py` (`ScopedHttpClient.request`, `SAFE_METHODS`, `DESTRUCTIVE_METHODS`) | `test_destructive.py::test_transport_blocks_state_changing_methods_by_default`, `test_egress.py::test_transport_rejects_non_safe_methods` |
| Proxy ruang lingkup menerapkan aturan metode yang sama pada permintaan HTTP biasa (plain HTTP) dari mesin eksternal | `api/app/scanning/egress_proxy.py` (`EgressProxy._handle_http`) | `test_review_net.py::test_the_proxy_refuses_state_changing_methods_without_the_authorization` |
| Dua kunci: izin proyek (`projects:manage`, seseorang, fitur lisensi `scan.destructive`, RoE bertanda tangan yang tersimpan, juga ditegakkan oleh `ck_project_destructive_requires_roe`) dan opt-in per pemindaian. Keduanya diperiksa saat perencanaan, persetujuan, dan dimulainya pemindaian; eksekusi menghitung `allow_destructive = scan.destructive and project.allow_destructive`. Mengganti RoE mencabut izin tersebut | `api/app/routers/projects.py` (`authorize_destructive`, `revoke_destructive`, `upload_roe`); `api/app/routers/scans.py` (`plan_scan`, `approve_scan`); `api/app/scanning/dispatch.py` (`_start_refusal`); `api/app/scanning/runner.py` (`_run_scan`) | `test_destructive.py::test_grant_requires_signed_roe`, `test_destructive.py::test_tester_cannot_grant`, `test_destructive.py::test_destructive_scan_refused_without_project_grant`, `test_destructive.py::test_destructive_scan_refused_at_approval_after_revoke`, `test_scan_queue.py::test_destructive_grant_is_rechecked_when_the_scan_starts`, `test_projects.py::test_replacing_the_roe_of_an_active_project_withdraws_the_destructive_grant` |
| Tidak ada kelas destruktif yang menjadi bagian dari profil normal, dan setiap pemeriksaan destruktif pada build ini adalah stub kosong: tidak ada lalu lintas destruktif yang dikirim, bahkan dengan kedua kunci | `api/app/enums.py` (`DestructiveClass`); `api/app/scanning/destructive.py` (`stub`, `is_implemented`, `NOT_IMPLEMENTED`) | `test_workflow.py::test_destructive_classes_are_not_in_any_plan`, `test_destructive.py::test_every_destructive_class_of_this_build_is_a_stub`, `test_destructive.py::test_the_plan_does_not_present_a_stub_as_an_attack_it_will_run` |
| Mesin eksternal berjalan dengan konfigurasi yang tidak merusak: Nuclei dengan `-etags intrusive,dos,fuzz`, `-dast=false`, dan hanya templat yang permintaannya `GET`, `HEAD`, atau `OPTIONS` (kecuali diotorisasi); ZAP hanya dengan spider (GET) dan pemindai pasif | `api/app/scanning/engines.py` (perintah Nuclei), `api/app/scanning/nuclei_screen.py` (`EXCLUDED_TAGS`), `api/app/scanning/zap.py` | `test_nuclei.py::test_command_is_airgapped_and_proxied`, `test_review_engines.py::test_a_template_is_held_to_get_head_and_options`, `test_zap.py::test_a_whole_target_is_spidered_get_only_and_read_passively` |
| Jadwal tidak pernah menjalankan pemindaian destruktif | `api/app/scanning/schedules.py` (`fire` membuat pemindaian dengan `destructive=False`) | `test_scan_schedules.py::test_invalid_schedules_are_rejected`, `test_scan_schedules.py::test_a_due_schedule_creates_an_approved_scan_that_runs_through_the_queue` |

#### 2.3.4 Invarian 4: ruang lingkup ditegakkan di bawah lapisan AI

> "Proxy keluar (egress proxy) membatasi mesin; mesin tidak dapat menjangkau apa pun yang tidak diizinkan proxy."

| Mekanisme | Lokasi dalam kode | Uji yang gagal jika mekanisme rusak |
|---|---|---|
| Kebijakan egress yang murni (pure) dan menolak secara bawaan (deny-by-default) memutuskan setiap koneksi: host di dalam ruang lingkup, port di dalam ruang lingkup (port target, 80, dan 443), waktu di dalam jendela, tidak ada alamat privat, loopback, link-local, reserved, atau shared kecuali diotorisasi oleh RoE, dan tidak ada alamat metadata cloud kecuali diotorisasi secara terpisah. Konteksnya dibangun hanya dari target dan proyeknya | `api/app/scanning/policy.py` (`evaluate`, `ip_category`, `scope_ports`, `METADATA_IPS`); `api/app/scanning/runner.py` (`build_context`) | `test_egress.py::test_out_of_scope_host_is_denied`, `test_egress.py::test_outside_window_is_denied`, `test_egress.py::test_private_and_loopback_denied_by_default`, `test_egress.py::test_metadata_ip_denied_even_when_private_allowed`, `test_egress.py::test_mapped_and_shared_addresses_are_not_public`, `test_scope_hardening.py::test_port_outside_the_scope_is_denied`, `test_scope_hardening.py::test_build_context_scopes_the_targets_port_plus_80_and_443` |
| Klien bawaan memeriksa setiap permintaan terhadap kebijakan dan hanya terhubung ke alamat yang telah diperiksanya (tanpa pencarian DNS kedua) | `api/app/scanning/transport.py` (`ScopedHttpClient._vet`, `pinned_send`) | `test_egress.py::test_transport_denies_out_of_scope`, `test_scope_hardening.py::test_client_refuses_another_port_on_the_scoped_host`, `test_scans.py::test_out_of_scope_address_fails_with_the_egress_reason` |
| Mesin eksternal dijalankan dengan diarahkan ke proxy ruang lingkup, yang menerapkan kebijakan yang sama pada setiap permintaan `CONNECT` dan HTTP biasa, serta menolak semuanya begitu pemindaian dihentikan | `api/app/scanning/egress_proxy.py` (`EgressProxy`); `api/app/scanning/proxy_thread.py` (`ProxyThread`); `api/app/scanning/runner.py` (`_run_engines`) | `test_scope_hardening.py::test_proxy_refuses_connect_to_another_port`, `test_scope_hardening.py::test_proxy_forwards_the_target_port_and_refuses_the_rest`, `test_nuclei.py::test_scope_proxy_refuses_everything_once_halted`, `test_zap.py::test_zap_is_started_silent_proxied_and_rate_limited` |
| Nuclei dibatasi pada apa yang dapat dilihat proxy: `-pt http`, `-no-interactsh`, dan hanya templat tanpa blok protokol non-HTTP dan tanpa port di luar ruang lingkup | `api/app/scanning/engines.py`; `api/app/scanning/nuclei_screen.py` | `test_scope_hardening.py::test_nuclei_is_held_to_http_templates`, `test_nuclei.py::test_nuclei_is_given_only_the_screened_templates`, `test_nuclei.py::test_a_template_for_a_port_out_of_scope_is_left_out` |

Batas invarian ini, dinyatakan agar tidak ada pembaca yang berasumsi lebih:

- Di dalam tunnel `CONNECT` (HTTPS), proxy hanya melihat host dan port, bukan metode atau jalur. Di sana, konfigurasi mesin itu sendiri (templat yang telah disaring, rencana pasif ZAP) yang menjaga permintaan tetap tidak merusak dan di luar jalur yang dikecualikan.
- MobSF (C-04) tidak berada di belakang proxy ruang lingkup. Sebagai gantinya, `compose.yaml` di root membatasinya pada jaringan internal (§3.1).
- RiftScope tidak dapat mencegah program yang dijalankannya membuka soketnya sendiri. README penerapan merekomendasikan firewall host yang hanya mengizinkan eksekutor menjangkau target berizin. RiftScope tidak mengonfigurasi atau memeriksa firewall tersebut.

**Sumber:** `README.md` (Non-negotiable invariants), `api/app/gate.py`, `api/app/verification.py`, `api/app/models.py`, `api/app/scanning/policy.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/proxy_thread.py`, `api/app/scanning/destructive.py`, `api/app/scanning/dispatch.py`, `api/app/ai/service.py`, `api/app/deps.py`, `api/tests/`, `deploy/README.md` (Network posture)

### 2.4 Batasan dan asumsi

**Batasan** (ditetapkan oleh desain atau kode):

| Batasan | Konsekuensi | Bukti |
|---|---|---|
| RiftScope harus dapat berjalan tanpa akses internet keluar. Image menyertakan setiap dependensi runtime (Node, Playwright, Chromium, font, serta biner Nuclei, jadx, apktool, dan ZAP) | Image dibangun di host yang terhubung ke internet. Templat Nuclei, data CVE, dan aturan tiba sebagai berkas bertanda tangan atau atas permintaan eksplisit (§4.8) | `deploy/Dockerfile.api`, `api/Dockerfile`, `deploy/README.md` §1 |
| Yang diwajibkan adalah PostgreSQL, bukan sekadar SQL: advisory lock, `FOR UPDATE SKIP LOCKED`, JSONB, enum native, indeks unik parsial, trigger pada `audit_log`, dan ekstensi `pg_trgm` | Mesin basis data lain tidak didukung. Role basis data harus diizinkan membuat `pg_trgm` (migrasi `0017`) | `api/app/scanning/dispatch.py`, `api/app/offline/packages.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `api/alembic/versions/0017_audit_log_paging_indexes.py` |
| Mesin eksternal bersifat opsional dan dipasang secara best-effort saat image dibangun. Unduhan Nuclei adalah build `linux_amd64` | Tanpa akses keluar saat build, atau pada arsitektur CPU lain, mesin melaporkan dirinya tidak tersedia dan rencana tidak dapat menyertakannya | `deploy/Dockerfile.api`, `api/app/scanning/engines.py` |
| Satu instalasi melayani satu pelanggan. Organisasi di dalamnya memisahkan data klien untuk client viewer; ini bukan layanan multi-tenant | Peran staf tanpa organisasi melihat semua organisasi | `api/app/scoping.py` |
| Versi mesin adalah konstanta `APP_VERSION = "0.1.0"` | Paket definisi yang memerlukan mesin yang lebih baru ditolak (§6.4) | `api/app/__init__.py`, `api/app/offline/package.py` |
| Satu proses API menerima paling banyak `RS_MAX_CONCURRENT_REQUESTS` (bawaan 16, paling banyak 32) permintaan sekaligus, dan nilainya harus lebih kecil daripada pool koneksi | Jika tidak, API menolak untuk berjalan; permintaan yang berlebih mendapat `503` setelah `RS_REQUEST_QUEUE_SECONDS` | `api/app/admission.py`, `api/app/config.py` (`capacity_problem`) |
| Reverse proxy menunggu API paling lama 300 detik | Operasi panjang dijaga agar tetap di bawah batas itu: satu analisis APK (paling lama 280 detik), satu usulan AI (240 detik), satu pemeriksaan pembaruan manual (anggaran unduh 240 detik) | `deploy/nginx.conf`, `api/app/config.py`, `api/app/offline/updates.py` (`DOWNLOAD_BUDGET_SECONDS`) |

**Asumsi** (RiftScope bergantung padanya tetapi tidak menegakkannya):

- Reverse proxy (C-05) berada di depan API dan menimpa `X-Real-IP`. Catatan audit mengambil alamat klien dari header tersebut (`api/app/deps.py`, `client_ip`).
- TLS diterminasi di depan C-05 dan `RS_PUBLIC_URL` adalah alamat `https://` di produksi, sehingga cookie sesi membawa atribut `Secure` (`api/app/config.py`).
- Jam host tidak jauh mendahului waktu sebenarnya. Jam yang dimundurkan tidak dapat menghidupkan kembali lisensi yang kedaluwarsa (§4.9), tetapi jam yang tidak sengaja dimajukan tetap mengikat sampai tanggal high-water yang tersimpan dihapus dari basis data.
- Operator menjaga `RS_SECRET_KEY` tetap rahasia dan stabil, serta mencadangkan basis data dan volume konten (RS-AM §9).
- Firewall host membatasi tujuan koneksi eksekutor pemindaian (README penerapan, "Network posture").
- Image rilis membawa kunci publik vendor di `api/vendor-keys/`. Pada commit yang didokumentasikan, direktori tersebut hanya berisi `README.md`, sehingga build dari kode sumber memercayai `RS_VENDOR_PUBLIC_KEY` (dan, hanya di lingkungan pengembangan, kunci pengembangan) atau tidak memercayai apa pun (§4.9).
- Jadwal dan semua waktu yang tersimpan menggunakan UTC.

**Sumber:** `deploy/Dockerfile.api`, `api/Dockerfile`, `deploy/nginx.conf`, `api/app/config.py`, `api/app/admission.py`, `api/app/scoping.py`, `api/app/__init__.py`, `api/app/offline/service.py` (`observe_date`), `api/vendor-keys/README.md`, `deploy/README.md`

## 3. Arsitektur

### 3.1 Tampilan kontainer

`compose.yaml` di root mendefinisikan lima layanan. Kelima layanan itu adalah tata letak acuan dokumen ini dan memiliki ID tetap `C-01` sampai `C-05`. Berkas compose Coolify dan luring adalah variannya (§3.4).

```mermaid
flowchart TB
    client(["Browser atau klien API"])
    targets(["Target berizin"])
    subgraph host["Host Docker: compose.yaml di root"]
        web["C-05 web<br/>nginx, aplikasi satu halaman<br/>port kontainer 80"]
        api["C-02 api<br/>FastAPI di atas uvicorn<br/>port kontainer 8000"]
        worker["C-03 worker<br/>python -m app.worker<br/>proxy ruang lingkup di dalam proses"]
        db[("C-01 db<br/>PostgreSQL 16<br/>port 5432")]
        mobsf["C-04 mobsf<br/>REST API MobSF<br/>port kontainer 8000"]
        vdb[("volume db-data")]
        vcontent[("volume content-data<br/>/data/offline")]
    end
    client -- "HTTP ke port 80<br/>dipublikasikan sebagai 8080 oleh override" --> web
    web -- "jaringan default: /api/ ke api:8000" --> api
    api -- "jaringan default: SQL" --> db
    worker -- "jaringan default: SQL" --> db
    api -- "jaringan mobsf, internal" --> mobsf
    worker -- "jaringan mobsf, internal" --> mobsf
    db --- vdb
    api --- vcontent
    worker --- vcontent
    worker -- "jaringan default: lalu lintas pemindaian" --> targets
```

Diagram ini menunjukkan lima kontainer, dua jaringan yang menghubungkannya (`default` dan jaringan internal `mobsf`), dua volume bernama, dan satu-satunya jalur keluar ke target berizin.

| ID | Layanan | Tanggung jawab | Image dan teknologi | Port | Jaringan | Volume persisten |
|---|---|---|---|---|---|---|
| C-01 | `db` | Basis data PostgreSQL untuk setiap tabel di §5.1, termasuk dokumen tersimpan, laporan, dan log audit | `postgres:16-alpine`. Pemeriksaan kesehatan (health check) `pg_isready -U riftscope -d riftscope` setiap 5 detik, 10 kali percobaan ulang. Pengguna dan basis data `riftscope`, kata sandi `${RS_DB_PASSWORD:-riftscope}` | 5432 hanya di jaringan compose. `docker-compose.override.yml` memublikasikan `127.0.0.1:5432:5432` untuk pengembangan lokal | `default` | `db-data` di `/var/lib/postgresql/data` |
| C-02 | `api` | REST API: proses masuk, gerbang otorisasi, perencanaan dan persetujuan, unggahan, laporan, lisensi, dan definisi. Saat mulai berjalan, layanan ini menerapkan migrasi dan membuat administrator pertama. Layanan ini menjalankan pengirim notifikasi dan sweep berkala. Dengan `RS_SCAN_WORKER: external`, layanan ini hanya mengantrekan pemindaian | Dibangun dari `./api` (`api/Dockerfile`): `python:3.12-slim` dengan Node 22, Chromium, Playwright 1.49.1, serta Nuclei, jadx, apktool, ZAP, dan JRE secara best-effort. Berjalan sebagai uid 10001 (`riftscope`). Perintah `alembic upgrade head && python -m app.seed && uvicorn app.main:app --host 0.0.0.0 --port 8000`. Bergantung pada `db` yang sehat (healthy) | 8000, diekspos ke jaringan compose, tidak dipublikasikan | `default`, `mobsf` | `content-data` di `/data/offline` |
| C-03 | `worker` | Eksekutor pemindaian: mengklaim pemindaian yang mengantre dan menjalankannya, memicu jadwal yang sudah jatuh tempo, menjalankan pekerjaan analisis mendalam APK, dan melakukan pemeriksaan definisi otomatis bila administrator telah mengaktifkannya | Build yang sama dengan C-02, perintah `python -m app.worker`. `restart: unless-stopped`, `stop_grace_period: 30s`. Bergantung pada `db` yang sehat dan `api` yang sudah berjalan. `RS_SCAN_WORKER_ID` bernilai bawaan `worker` | Tidak ada | `default`, `mobsf` | `content-data` di `/data/offline` |
| C-04 | `mobsf` | Mobile Security Framework, dipanggil melalui REST API-nya untuk tahap MobSF dalam analisis mendalam APK | `opensecurity/mobile-security-framework-mobsf:latest` (versinya tidak dipatok, OI-05). `MOBSF_API_KEY` dari `RS_MOBSF_API_KEY`, `MOBSF_DOMAIN_MALWARE_SCAN: "0"`, `restart: unless-stopped` | 8000, hanya diekspos di `mobsf` | `mobsf` | Tidak ada |
| C-05 | `web` | nginx: menyajikan aplikasi satu halaman (single-page application) yang telah dibangun dan meneruskan `/api/` ke `api:8000` sebagai reverse proxy, dengan batas body per rute dan header keamanan | Dibangun dari `./web` (`web/Dockerfile`): tahap build `node:22-alpine` dengan pnpm 10.28.0, runtime `nginx:1.27-alpine` dengan `web/nginx.conf`. `SERVICE_FQDN_WEB_80: "/"` memungkinkan Coolify memberinya domain. Bergantung pada `api` | 80, diekspos, tidak dipublikasikan. Override memublikasikan `8080:80` | `default` | Tidak ada |

Jaringan dan volume yang dideklarasikan dalam `compose.yaml`:

- `default`: jaringan bawaan proyek (tidak dideklarasikan secara eksplisit). C-01, C-02, C-03, dan C-05 berada di jaringan ini. Jaringan ini adalah jalur ke target pemindaian.
- `mobsf`: `internal: true`, sehingga tidak memiliki jalur keluar dari host. Hanya C-02, C-03, dan C-04 yang berada di jaringan ini. MobSF tidak berada di belakang proxy ruang lingkup dan, jika dibiarkan, menghubungi host yang disebut oleh suatu aplikasi; jaringan inilah yang mencegahnya.
- `db-data`: berkas basis data.
- `content-data`: templat Nuclei yang diunggah, bundel dan paket definisi yang diimpor, serta APK yang menunggu analisis mendalam (§5.5). C-02 menulisnya dan C-03 membacanya.

C-02 dan C-03 memerlukan `RS_SECRET_KEY` yang sama (C-03 mendekripsi kredensial target yang tersimpan, §5.4), basis data yang sama, dan volume konten yang sama. Keduanya tidak berbagi memori: antrean, permintaan penghentian, dan kill switch (penghenti darurat) disampaikan melalui basis data (§4.3).

#### 3.1.1 Tempat proxy keluar berjalan

Proxy ruang lingkup **bukan kontainer atau proses tersendiri**. Proxy ini berjalan di dalam proses mana pun yang mengeksekusi pemindaian: C-03 pada `compose.yaml` di root, atau C-02 bila `RS_SCAN_WORKER=embedded` (tata letak Coolify dan luring).

- Untuk setiap eksekusi mesin eksternal dalam suatu pemindaian, `runner._run_engines` membuka `ProxyThread`, yang menjalankan `EgressProxy` pada event loop asyncio miliknya sendiri di thread latar.
- Proxy mendengarkan di `127.0.0.1` pada port efemeral (`asyncio.start_server(..., host, 0)`), sehingga hanya proses di kontainer yang sama yang dapat menjangkaunya.
- Subproses mesin dijalankan dengan diarahkan ke proxy tersebut: Nuclei dengan `-proxy <url>`, ZAP dengan `-config network.connection.httpProxy.*`. Mesin dijalankan dengan lingkungan minimal (`PATH`, `HOME`, `XDG_*`, `LANG`, `TMPDIR`), bukan lingkungan eksekutor yang memuat alamat basis data dan kunci rahasia.
- Proxy dihentikan, dan setiap koneksi yang dipegangnya ditutup, saat eksekusi mesin berakhir.
- Pemeriksaan bawaan, crawl, login, dan pemeriksaan TLS tidak menggunakan proxy. Semuanya mengirim melalui `ScopedHttpClient`, yang menerapkan kebijakan egress yang sama (`policy.evaluate`) secara langsung (§4.4).

```mermaid
flowchart LR
    subgraph exec["Proses eksekutor pemindaian: C-03, atau C-02 bila embedded"]
        run["Thread pemindaian<br/>runner._run_scan"]
        client["ScopedHttpClient<br/>pemeriksaan, crawl, login, TLS"]
        proxy["EgressProxy<br/>127.0.0.1, port efemeral<br/>thread sendiri: ProxyThread"]
    end
    nuclei["subproses nuclei"]
    zap["subproses zap.sh"]
    target(["Host dan port target"])
    run --> client
    run -- "satu per eksekusi mesin" --> proxy
    run -- "-proxy URL" --> nuclei
    run -- "konfigurasi httpProxy" --> zap
    nuclei -- "CONNECT atau HTTP bentuk absolut" --> proxy
    zap -- "CONNECT atau HTTP bentuk absolut" --> proxy
    client -- "policy.evaluate, lalu koneksi yang dipatok" --> target
    proxy -- "policy.evaluate, lalu alamat yang telah diperiksa" --> target
```

Diagram ini menunjukkan bahwa kedua jalur ke target, yaitu klien bawaan dan proxy ruang lingkup yang digunakan Nuclei dan ZAP, berada di dalam proses eksekutor dan menerapkan kebijakan egress yang sama sebelum terhubung.

**Sumber:** `compose.yaml`, `docker-compose.override.yml`, `api/Dockerfile`, `web/Dockerfile`, `web/nginx.conf`, `api/app/scanning/proxy_thread.py` (`ProxyThread`), `api/app/scanning/egress_proxy.py` (`EgressProxy.start`), `api/app/scanning/runner.py` (`_run_engines`), `api/app/scanning/engines.py` (`child_environment`, perintah Nuclei), `api/app/scanning/zap.py`

### 3.2 Tampilan komponen backend

Backend adalah satu paket Python, `api/app` (180 modul). Kode yang sama berjalan di C-02 dan C-03; `RS_SCAN_WORKER` menentukan proses mana yang mengeksekusi pemindaian dan pekerjaan APK. Komponen di bawah ini mengelompokkan modulnya menurut tanggung jawab.

| ID | Komponen | Tanggung jawab | Modul utama | Berjalan di |
|---|---|---|---|---|
| C-06 | Lapisan HTTP API | Pabrik aplikasi (application factory), penjaga saat mulai berjalan, rantai middleware (batas body, admission, CORS, cookie status OIDC, header CSRF, dan header keamanan), pendaftaran router di bawah `/api`, pemetaan galat (penolakan lisensi ke `403`, nilai yang tidak dapat disimpan ke `422`) | `main.py`, `body_limit.py`, `admission.py`, `routers/__init__.py`, `routers/health.py` | C-02 |
| C-07 | Identitas dan akses | Proses masuk dengan kata sandi dan penguncian akun, proses masuk OIDC, cookie sesi bertanda tangan, token API, peran dan izin, pembatasan cakupan organisasi, rute khusus manusia | `security.py`, `sessions.py`, `deps.py`, `rbac.py`, `scoping.py`, `api_tokens.py`, `routers/auth.py`, `routers/oidc.py`, `routers/users.py`, `routers/organizations.py`, `routers/api_tokens.py` | C-02 |
| C-08 | Otorisasi penugasan (engagement) | Proyek, dokumen RoE, target, verifikasi kepemilikan, dan gerbang keras | `gate.py`, `verification.py`, `documents.py`, `routers/projects.py`, `routers/targets.py`, `routers/documents.py` | C-02 |
| C-09 | Orkestrasi pemindaian | Planner deterministik, sidik jari (fingerprint) rencana, persetujuan, antrean dan dispatcher, loop eksekutor, heartbeat dan reaper, kill switch, jadwal, titik masuk worker | `scanning/planner.py`, `scanning/plan_basis.py`, `scanning/dispatch.py`, `scanning/monitor.py`, `scanning/killswitch.py`, `scanning/schedules.py`, `worker.py`, `routers/scans.py`, `routers/schedules.py`, `routers/system.py` (kill switch, monitor) | C-02 (sisi API), eksekutor |
| C-10 | Mesin pemindaian | Satu eksekusi rencana: tahap, login, crawl, pemeriksaan bawaan, pemeriksaan TLS, stub destruktif, normalisasi, deduplikasi dan penyimpanan, uji ulang | `scanning/runner.py`, `scanning/stages.py`, `scanning/transport.py`, `scanning/policy.py`, `scanning/checks.py`, `scanning/crawl.py`, `scanning/auth.py`, `scanning/tls_check.py`, `scanning/normalize.py`, `scanning/destructive.py`, `scanning/retest.py`, `target_auth.py` | Eksekutor; uji ulang dan uji login di C-02 |
| C-11 | Proxy ruang lingkup dan mesin eksternal | Forward proxy yang menegakkan kebijakan egress untuk mesin eksternal; adaptor Nuclei dan ZAP; penyaringan dan resolusi templat Nuclei | `scanning/egress_proxy.py`, `scanning/proxy_thread.py`, `scanning/engines.py`, `scanning/nuclei.py`, `scanning/nuclei_screen.py`, `scanning/zap.py` | Eksekutor |
| C-12 | Temuan dan triase | Siklus hidup temuan, triase dan remediasi, penerimaan risiko, aturan positif palsu, pemetaan kepatuhan, panduan remediasi | `triage.py`, `findings_scope.py`, `suppressions.py`, `risk_acceptance.py`, `compliance.py`, `resolutions_seed.py`, `reporting/mitigation.py`, `routers/findings.py`, `routers/suppressions.py` | C-02 |
| C-13 | Analisis aplikasi seluler | Analisis statis APK di dalam permintaan, lalu pekerjaan analisis mendalam (MobSF, dekompilasi, tinjauan AI) | `apk/analyzer.py`, `apk/service.py`, `apk/pipeline.py`, `apk/mobsf.py`, `apk/decompile.py`, `apk/rules.py`, `routers/apk.py` | C-02 (unggahan), eksekutor (pekerjaan) |
| C-14 | Spesifikasi pemindaian Focus | Mengurai spesifikasi API yang diunggah menjadi katalog fungsi yang disetujui oleh seseorang | `specs/parsers.py`, `scanning/focus.py`, `routers/specs.py` | C-02 |
| C-15 | Lapisan AI | Tujuh agen yang hanya mengusulkan, penyedia (provider), redaksi, pratinjau, batch, statistik, dan catatan pengawasan | `ai/service.py`, `ai/agents/*`, `ai/providers/*`, `ai/redaction.py`, `ai/prompts.py`, `routers/ai.py` | C-02; tahap tinjauan APK di eksekutor |
| C-16 | Pelaporan | Satu set data yang dirender sebagai HTML/PDF, DOCX, SARIF, JSON, CSV, XLSX, dan Jira JSON; kesegaran (freshness) dan delta | `reporting/generate.py`, `reporting/dataset.py`, `reporting/html.py`, `reporting/pdf.py`, `reporting/html_to_pdf.cjs`, `reporting/docx_report.py`, `reporting/machine.py`, `reporting/tracker.py`, `reporting/freshness.py`, `routers/reports.py` | C-02 |
| C-17 | Lisensi dan hak penggunaan | Kunci vendor tepercaya, verifikasi dan pemasangan lisensi, kunci lisensi dan permintaan aktivasi, aktivasi daring (online), fitur dan batas edisi | `entitlements.py`, `offline/trust.py`, `offline/signing.py`, `offline/license.py`, `offline/licensekey.py`, `offline/service.py`, `offline/online.py`, `routers/offline.py` | C-02 |
| C-18 | Definisi dan pembaruan konten | Bundel v1, bundel v2 dan paket definisi, pencabutan dan fallback, pemeriksaan daring, serta agen pembaruan otomatis | `offline/bundle.py`, `offline/package.py`, `offline/packages.py`, `offline/defs.py`, `offline/updates.py`, `offline/agent.py` | C-02 (impor, pemeriksaan manual), eksekutor (pemeriksaan otomatis) |
| C-19 | Konfigurasi pemindaian | Pengaturan mesin, daftar probe, aturan header, aturan APK, preset, riwayat konfigurasi, ekspor dan impor | `scanning/settings.py`, `scanning/wordlists.py`, `scanning/header_rules.py`, `scan_config_history.py`, `routers/system.py`, `routers/scan_presets.py`, `routers/scan_config_history.py` | C-02; dibaca oleh eksekutor |
| C-20 | Notifikasi dan integrasi | Outbox dan pengirim notifikasi, permintaan keluar yang dijaga dari SSRF, klien Jira dan GitHub Issues | `notify.py`, `outbound.py`, `trackers/service.py`, `trackers/jira.py`, `trackers/github.py`, `routers/notifications.py`, `routers/trackers.py` | C-02 |
| C-21 | Log audit | Catatan audit berantai hash yang hanya-tambah (append-only), serta verifikasi rantai | `audit.py`, `routers/audit.py` | C-02 dan eksekutor (keduanya menulis entri) |
| C-22 | Unggahan dan berkas | Pembacaan berbatas, unggahan yang dikirim per bagian, direktori kerja privat untuk program eksternal | `uploads.py`, `staging.py`, `workdirs.py`, `routers/uploads.py` | C-02; `workdirs.py` di eksekutor |
| C-23 | Persistensi dan pemeliharaan | Pengaturan, mesin dan sesi basis data, model ORM, migrasi, seeding, sweep berkala | `config.py`, `db.py`, `models.py`, `enums.py`, `seed.py`, `sweeps.py`, `api/alembic/` | Keduanya |

"Eksekutor" berarti proses yang mengeksekusi pemindaian: C-03 bila `RS_SCAN_WORKER=external`, selain itu C-02.

```mermaid
flowchart LR
    c06["C-06 Lapisan HTTP API"] --> c07["C-07 Identitas dan akses"]
    c06 --> c08["C-08 Otorisasi penugasan"]
    c06 --> c09["C-09 Orkestrasi pemindaian"]
    c06 --> c13["C-13 Analisis aplikasi seluler"]
    c06 --> c15["C-15 Lapisan AI"]
    c06 --> c16["C-16 Pelaporan"]
    c06 --> c17["C-17 Lisensi"]
    c06 --> c18["C-18 Definisi"]
    c09 --> c08
    c09 --> c10["C-10 Mesin pemindaian"]
    c10 --> c11["C-11 Proxy ruang lingkup dan mesin"]
    c10 --> c12["C-12 Temuan"]
    c10 --> c19["C-19 Konfigurasi pemindaian"]
    c18 --> c19
    c15 -. "hanya usulan, diterapkan setelah disetujui" .-> c12
    c15 -. "planner membuat rencana yang menunggu persetujuan" .-> c09
    c09 --> c17
    c09 --> c20["C-20 Notifikasi"]
    c09 --> c21["C-21 Log audit"]
```

Diagram ini menunjukkan dependensi utama antarkomponen: permintaan masuk melalui C-06, pemindaian mengalir dari orkestrasi (C-09) ke mesin (C-10) dan proxy ruang lingkup (C-11), dan lapisan AI (C-15) menjangkau temuan dan rencana hanya melalui usulan yang disetujui. Sebagian besar komponen juga menulis entri audit melalui C-21, dan semuanya menggunakan persistensi (C-23); garis-garis tersebut dihilangkan agar diagram mudah dibaca.

**Sumber:** `api/app/main.py`, `api/app/worker.py`, `api/app/scanning/dispatch.py`, `api/app/routers/`, `api/app/scanning/`, `api/app/offline/`, `api/app/ai/`, `api/app/apk/`, `api/app/reporting/`, `api/app/trackers/`

### 3.3 Struktur frontend

Aplikasi web adalah aplikasi satu halaman (single-page application, SPA) di `web/`, ditulis dalam TypeScript dengan React dan dibangun oleh Vite menjadi berkas statis. C-05 menyajikan berkas tersebut dan meneruskan `/api/` sebagai proxy, sehingga browser hanya berkomunikasi dengan satu origin. Server pengembangan (`pnpm dev`, port 5173) justru meneruskan `/api` ke `http://localhost:8000` (`web/vite.config.ts`).

**Inisialisasi** (`web/src/main.tsx`). Tema diterapkan sebelum tampilan pertama dirender. Aplikasi dibungkus oleh klien TanStack Query, `BrowserRouter`, penyedia tema, penyedia tooltip, dan `AuthProvider`. Penangan galat global klien query melakukan dua hal: `401` saat pengguna masih masuk menghapus data pengguna di cache, sehingga penjaga rute mengarahkan orang tersebut untuk masuk kembali ("Your session ended"); penolakan lisensi (`403` dengan `code` `feature`, `limit`, atau `entitlement`) membaca ulang hak penggunaan. Pembacaan yang gagal dicoba ulang satu kali, tetapi tidak pernah untuk jawaban `4xx`.

**Perutean dan penjaga izin** (`web/src/App.tsx`, `web/src/routes/ProtectedRoute.tsx`). Setiap halaman kecuali `/login` dan halaman tidak ditemukan (not-found) berada di dalam shell yang memerlukan autentikasi (`AppShell`). `ProtectedRoute` mengarahkan pengguna yang belum masuk ke `/login` beserta jalur kembalinya, dan pengguna tanpa izin rute tersebut ke `/`. Halaman yang tidak dilalui alur kerja sehari-hari dimuat secara lazy (`lib/lazyPage.ts`).

| Jalur | Halaman | Izin yang diperlukan di UI |
|---|---|---|
| `/login` | `LoginPage` | Tidak ada |
| `/` | `OverviewPage` | Sudah masuk |
| `/projects`, `/projects/:id` | `ProjectsPage`, `ProjectDetailPage` | `projects:read` |
| `/projects/:projectId/targets/:targetId`, `/targets` | `TargetPage`, `TargetsPage` | `targets:read` |
| `/findings` | `FindingsPage` | `findings:read` |
| `/scans` | `ScansDashboardPage` | `targets:read` |
| `/suppressions` | `SuppressionRulesPage` | `findings:triage` |
| `/organizations` | `OrganizationsPage` | `orgs:manage` |
| `/audit` | `AuditPage` | `audit:read` |
| `/users` | `UsersPage` | `users:read` |
| `/system/offline`, `/system/notifications` | `OfflinePage`, `NotificationsPage` | `system:manage` |
| `/system/scan-configuration` | `ScanConfigurationPage` | `scans:run` |
| `/system/ai` | `AiConsolePage` | `ai:propose` |
| `/account/tokens`, `/gallery` | `ApiTokensPage`, `GalleryPage` | Sudah masuk |

Jalur lama dialihkan: `/engagements` dan `/engagements/:id` ke halaman proyek, `/mobile` ke `/targets`, `/system/scan-tuning` ke `/system/scan-configuration`. Navigasi (`web/src/lib/nav.ts`) mengelompokkan halaman di bawah **Workspace**, **Assess**, **Govern**, dan **System**, dengan label **Overview**, **Projects**, **Targets**, **Findings**, **Scans**, **False-positive rules**, **Organizations**, **Audit log**, **Users**, **Scan configuration**, **AI Console**, **Licensing & Offline**, **Notifications**, dan **Design system**.

Pemeriksaan izin di UI hanya menyembunyikan apa yang tidak dapat dilakukan pengguna. `can(permission)` (`web/src/features/auth/AuthContext.tsx`) membaca daftar izin yang dikembalikan `GET /api/auth/me`, yang dihitung server dari `api/app/rbac.py`. Penegakan selalu dilakukan di server (§7.3).

**Klien API** (`web/src/lib/api.ts`). Pembungkus `fetch` yang tipis memanggil `/api<path>` dengan `credentials: "same-origin"`, menambahkan `X-RiftScope-CSRF: 1` pada setiap permintaan yang bukan `GET`, `HEAD`, atau `OPTIONS`, dan mengubah `detail` dari FastAPI menjadi `ApiError`. `getPage` membaca header `X-Total-Count` dari daftar berhalaman. Berkas besar dikirim melalui `web/src/lib/upload.ts`, yang mengirimnya per bagian dengan ukuran yang diusulkan server (`chunk_bytes`, 4 MB) dan mencoba ulang bagian yang gagal hingga empat kali percobaan.

**Tata letak kode sumber** (`web/src/`):

| Direktori | Isi |
|---|---|
| `features/` | Satu folder per area produk (15): `account`, `ai`, `apk`, `audit`, `auth`, `findings`, `licensing`, `organizations`, `projects`, `reports`, `scans`, `specs`, `system`, `targets`, `users` |
| `components/ui/` | Komponen dasar sistem desain (tombol, dialog, tabel, tab, lencana tingkat keparahan, toast) yang dibangun di atas primitif Radix |
| `components/layout/` | Shell aplikasi, palet perintah, lembar pintasan, bilah status, header halaman, error boundary, penyedia tema |
| `lib/` | Klien API, unggahan, label, navigasi, tipe, pemformatan, dan hook |
| `pages/` | Overview, galeri sistem desain, halaman tidak ditemukan |
| `routes/` | `ProtectedRoute` |
| `styles/` | Token desain dan gaya global |

Pohon kode sumber memuat 208 berkas TypeScript: 156 berkas aplikasi, 49 berkas uji (Vitest dengan Testing Library), dan 3 helper uji di `test/`.

**Sumber:** `web/package.json`, `web/vite.config.ts`, `web/src/main.tsx`, `web/src/App.tsx`, `web/src/routes/ProtectedRoute.tsx`, `web/src/features/auth/AuthContext.tsx`, `web/src/lib/api.ts`, `web/src/lib/upload.ts`, `web/src/lib/nav.ts`, `api/app/staging.py` (`CHUNK_BYTES`)

### 3.4 Tampilan penerapan (deployment)

Tiga berkas compose digunakan untuk menerapkan RiftScope. Ketiganya membangun image dari repositori ini; tidak satu pun menarik image RiftScope yang dipublikasikan.

| Aspek | `compose.yaml` (dengan `docker-compose.override.yml`) | `deploy/docker-compose.coolify.yml` | `deploy/docker-compose.offline.yml` |
|---|---|---|---|
| Tujuan penggunaan | Mulai cepat, pengembangan lokal, uji asap (smoke test) CI | Self-hosting terhubung di Coolify | On-premises dan air-gapped |
| Layanan | `db`, `api`, `worker`, `mobsf`, `web` | `db`, `api`, `web`; `mobsf` berupa blok opsional yang dinonaktifkan sebagai komentar | `db`, `api`, `web` |
| Image API | `api/Dockerfile` (`python:3.12-slim`) | `deploy/Dockerfile.api` (`python:3.13-slim`) | `deploy/Dockerfile.api`, dengan tag `riftscope/api:offline` |
| Image web | `web/Dockerfile` dengan `web/nginx.conf` | `deploy/Dockerfile.web` dengan `deploy/nginx.conf` | `deploy/Dockerfile.web`, dengan tag `riftscope/web:offline` |
| Image basis data | `postgres:16-alpine` | `postgres:16` | `postgres:16` |
| `RS_ENV` | `${RS_ENV:-development}`; `.env.example` menetapkan `development` | `production` | `production` |
| `RS_AIR_GAPPED` | Tidak ditetapkan (bawaan `false`) | Tidak ditetapkan dalam berkas, tetapi image menetapkan `RS_AIR_GAPPED=true` (OI-01) | `"true"` |
| Yang mengeksekusi pemindaian | `worker` (`RS_SCAN_WORKER: external` pada kedua layanan) | `api` (bawaan `embedded`) | `api` (bawaan `embedded`) |
| Sumber rahasia | `.env` di samping `compose.yaml`; `RS_SECRET_KEY` dan `RS_MOBSF_API_KEY` wajib (`${VAR:?…}`) | Variabel `SERVICE_*` yang dibuat Coolify; operator menetapkan `RS_VENDOR_PUBLIC_KEY` | `deploy/offline.env` melalui `env_file` (OI-16) |
| Jaringan | `default`; `mobsf` (`internal: true`) | `default` (jaringan `mobsf` dinonaktifkan sebagai komentar) | `data` (`internal: true`: `db`, `api`) dan `edge` (`api`, `web`) |
| Port yang dipublikasikan | Tidak ada di `compose.yaml`; override memublikasikan `web` `8080:80` dan `db` `127.0.0.1:5432:5432` | Tidak ada; proxy Coolify memberi `web` domain dengan TLS (`SERVICE_FQDN_WEB_80`) | `web` `${RS_HTTP_PORT:-8080}:80` |
| Volume | `db-data`, `content-data` | `db-data`, `offline-data` | `db-data`, `offline-data` |
| Pemeriksaan kesehatan | `db` | `db`; `api` (`curl -fsS http://localhost:8000/api/health`) | `db` |
| Kebijakan restart | `worker`, `mobsf`: `unless-stopped` | Tidak dideklarasikan | `db`, `api`, `web`: `unless-stopped` |
| `RS_COOKIE_SECURE` | Mengikuti `RS_PUBLIC_URL` kecuali ditetapkan | `"true"` | Mengikuti `RS_PUBLIC_URL` kecuali ditetapkan |
| MobSF | Layanan `mobsf`; `RS_MOBSF_URL` bernilai bawaan `http://mobsf:8000` | Opsional; `RS_MOBSF_URL` yang kosong menonaktifkan tahap ini | Tidak disertakan; `offline.env.example` menunjukkan cara mengarahkan ke MobSF yang dijalankan operator |

**Kedua image API berbeda** (OI-04). `api/Dockerfile` berjalan sebagai `USER riftscope` (uid 10001) dan menjalankan uvicorn tanpa `exec`. `deploy/Dockerfile.api` menambahkan `postgresql-client`, menetapkan `RS_ENV=production`, `RS_AIR_GAPPED=true`, dan `UV_OFFLINE=1` di dalam image, dijalankan melalui `deploy/api-entrypoint.sh` (yang menyerahkan `/data/offline` kepada pengguna layanan lalu melepaskan hak root dengan `setpriv`), dan menjalankan uvicorn dengan `exec` sehingga uvicorn menerima sinyal penghentian. Hanya build `api/Dockerfile` yang memberlakukan `api/.dockerignore`; `deploy/Dockerfile.api` menyalin `api/` dari root repositori (OI-RA-05). Kedua image memasang Node 22, Chromium dari arsip Debian, Playwright 1.49.1, Nuclei 3.11.1 dan ZAP 2.17.0 (masing-masing diperiksa terhadap SHA-256 yang dipublikasikan), jadx 1.5.1 dan apktool 2.11.1 (tanpa checksum), semuanya secara best-effort.

**Urutan start-up.**

1. C-01 dijalankan; C-02 menunggu pemeriksaan kesehatannya (`depends_on: condition: service_healthy`).
2. C-02 menjalankan `alembic upgrade head`, lalu `python -m app.seed` (membuat administrator pertama jika belum ada), lalu uvicorn (§5.3).
3. `create_app` menolak untuk berjalan bila `RS_SECRET_KEY` tidak dapat digunakan, bila konfigurasi kunci vendor ditolak, bila `RS_UPDATE_SERVER_URL` bukan `https://` di luar lingkungan pengembangan, atau bila batas permintaan tidak sesuai dengan pool koneksi (§4.1, §4.9).
4. Hook start-up menyinkronkan kill switch dari basis data, mengisi pustaka remediasi, mencatat baseline riwayat konfigurasi pemindaian, dan, hanya bila C-02 yang mengeksekusi pemindaian, menutup pemindaian dan pekerjaan APK yang ditinggalkan oleh eksekusi terakhirnya serta memulai loop eksekutor. Pengirim notifikasi dan sweep berkala dimulai bila `RS_BACKGROUND_JOBS` bernilai true (bawaan).
5. Pada tata letak root, C-03 dijalankan setelah C-02 berjalan. Layanan ini tidak menjalankan migrasi: jika layanan ini menjangkau basis data sebelum migrasi selesai, layanan ini gagal dan `restart: unless-stopped` menjalankannya kembali (komentar di `compose.yaml`). Layanan ini menolak untuk berjalan dengan kunci rahasia yang tidak dapat digunakan, dengan pengaturan eksekutor yang memungkinkan pemindaian berjalan lebih lama daripada barisnya, dan dengan ID worker yang sedang dilaporkan oleh worker lain yang masih aktif (§4.3).

**Reverse proxy** (C-05, blok server yang identik di `web/nginx.conf` dan `deploy/nginx.conf`):

| Lokasi | Upstream | Batas body | Tujuan |
|---|---|---|---|
| `/api/` | `http://api:8000` | 2 MB | API JSON |
| `^/api/uploads/[^/]+$` | `http://api:8000` | 8 MB | Satu bagian dari unggahan yang dikirim per bagian |
| Unggahan APK, templat Nuclei, dan bundel yang dikirim utuh | `http://api:8000` | 512 MB | `/api/(projects\|targets)/{id}/apk`, `/api/system/nuclei-templates`, `/api/system/bundles` |
| Dokumen, spesifikasi, tempelan massal, impor konfigurasi | `http://api:8000` | 20 MB | RoE, surat, spesifikasi, `targets/bulk`, `scan-wordlists/bulk`, `scan-config/import` |
| `/`, `/index.html` | SPA statis | Tidak berlaku | Fallback SPA ke `index.html`; `Cache-Control: no-cache` |
| `/assets/` | Berkas statis | Tidak berlaku | Bundel ber-fingerprint, di-cache selama satu tahun; berkas yang tidak ada menghasilkan `404` |

Untuk setiap lokasi API, nginx menetapkan `Host`, `X-Real-IP` (ditimpa dengan alamat yang terhubung), `X-Forwarded-For`, dan `X-Forwarded-Proto`, serta menunggu hingga 300 detik (`proxy_read_timeout`). nginx menyembunyikan versinya (`server_tokens off`), mengirim `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, dan `Referrer-Policy: same-origin` pada setiap lokasi, dan pada lokasi SPA mengirim Content-Security-Policy yang hanya mengizinkan skrip, gaya (ditambah gaya inline), gambar, font, dan koneksi dari origin yang sama, dengan `frame-ancestors 'none'`. API menerapkan batas body-nya sendiri, baik berada di belakang nginx maupun tidak (`api/app/body_limit.py`, §7.4).

```mermaid
flowchart LR
    op(["Browser operator"])
    subgraph offline["deploy/docker-compose.offline.yml"]
        web["web<br/>nginx, port dipublikasikan"]
        api["api<br/>mengeksekusi pemindaian, embedded"]
        db[("db")]
    end
    targets(["Target berizin"])
    op -- "RS_HTTP_PORT ke 80" --> web
    web -- "jaringan edge" --> api
    api -- "jaringan data, internal" --> db
    api -- "lalu lintas pemindaian, sebaiknya dibatasi<br/>oleh firewall host" --> targets
```

Diagram ini menunjukkan tata letak luring: hanya `web` yang memublikasikan port, basis data berada sendiri bersama API di jaringan internal, dan API sendiri yang mengeksekusi pemindaian.

**Sumber:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `deploy/offline.env.example`, `.env.example`, `api/Dockerfile`, `deploy/Dockerfile.api`, `deploy/api-entrypoint.sh`, `web/Dockerfile`, `deploy/Dockerfile.web`, `web/nginx.conf`, `deploy/nginx.conf`, `api/app/main.py` (`create_app`, hook start-up), `api/app/worker.py` (`main`), `api/app/seed.py`

### 3.5 Tumpukan teknologi

Versi yang dicantumkan adalah versi yang di-resolve pada commit `814d332`: paket Python dari `api/uv.lock` (penentu versi di `api/pyproject.toml` dalam tanda kurung), paket web dari `web/pnpm-lock.yaml`, serta komponen sistem dari Dockerfile dan berkas compose.

| Lapisan | Komponen dan versi | Tempat ditetapkan |
|---|---|---|
| Runtime backend | Python 3.12 (`api/Dockerfile`) atau 3.13 (`deploy/Dockerfile.api`); `requires-python >=3.12` | Dockerfile, `api/pyproject.toml` |
| Framework web | FastAPI 0.162.0 (`>=0.115`) di atas Starlette 1.10.0; uvicorn 0.54.0 (`uvicorn[standard]>=0.30`) | `api/uv.lock` |
| Akses data | SQLAlchemy 2.1.6 (`>=2.0.30`), Alembic 1.20.1 (`>=1.13`), psycopg 3.3.6 (`psycopg[binary]>=3.2`) | `api/uv.lock` |
| Pengaturan dan validasi | pydantic 2.14.1, pydantic-settings 2.16.1 | `api/uv.lock` |
| Autentikasi | argon2-cffi 25.1.0, PyJWT 2.15.1, Authlib 1.9.1 (klien OIDC), itsdangerous 2.2.0 (cookie status OIDC bertanda tangan) | `api/uv.lock` |
| Kriptografi | cryptography 50.0.2 (verifikasi Ed25519, HKDF, Fernet) | `api/uv.lock` |
| HTTP keluar dan DNS | httpx 0.28.1, dnspython 2.9.0 | `api/uv.lock` |
| Penguraian dan dokumen | python-multipart 0.0.32, PyYAML 6.0.3, python-docx 1.2.0, pypdf 6.21.3, openpyxl 3.1.5, cvss 3.6 | `api/uv.lock` |
| Perenderan PDF | Node.js 22 (NodeSource `setup_22.x`), Playwright 1.49.1, Chromium dan `fonts-liberation` dari arsip Debian; Geist dan Geist Mono disematkan (`api/app/reporting/fonts/`) | Dockerfile |
| Mesin pemindaian | Nuclei 3.11.1, ZAP 2.17.0, `default-jre-headless` dari Debian | Argumen build Dockerfile |
| Perangkat APK | jadx 1.5.1, apktool 2.11.1; MobSF `opensecurity/mobile-security-framework-mobsf:latest` | Argumen build Dockerfile, `compose.yaml` |
| Pengemasan | uv 0.5.11 | Dockerfile |
| Basis data | PostgreSQL 16 (`postgres:16-alpine` di `compose.yaml` dan CI, `postgres:16` di berkas deploy); ekstensi `pg_trgm` | Berkas compose, `.github/workflows/ci.yml`, migrasi `0017` |
| Server web | nginx 1.27 (`nginx:1.27-alpine`) | `web/Dockerfile`, `deploy/Dockerfile.web` |
| Pustaka frontend | React 19.3.1, React Router DOM 7.18.4, TanStack Query 5.105.0, primitif Radix UI (misalnya `@radix-ui/react-dialog` 1.3.1), lucide-react 1.62.0, clsx 2.1.1, font Geist (`@fontsource-variable/geist` 5.3.0) | `web/pnpm-lock.yaml` |
| Build frontend | TypeScript 6.0.3, Vite 8.3.5, Tailwind CSS 4.3.3, Node 22 (`node:22-alpine` atau `node:22-slim`), pnpm 10.28.0 | `web/pnpm-lock.yaml`, `web/package.json`, Dockerfile |
| Perangkat mutu | pytest 9.1.1, ruff 0.17.3, mypy 2.4.0 (grup dev Python); ESLint 10.13.0, Vitest 5.0.5, jsdom 30.1.3 | `api/uv.lock`, `web/pnpm-lock.yaml` |
| Penyedia AI (opsional) | Endpoint self-hosted yang kompatibel dengan OpenAI melalui httpx; atau penyedia yang di-hosting melalui SDK `anthropic`, yang bukan dependensi yang dideklarasikan (OI-02). ID model bawaan `claude-opus-5-5` | `api/app/ai/providers/`, `api/app/config.py` |

**Sumber:** `api/pyproject.toml`, `api/uv.lock`, `web/package.json`, `web/pnpm-lock.yaml`, `api/Dockerfile`, `deploy/Dockerfile.api`, `web/Dockerfile`, `deploy/Dockerfile.web`, `compose.yaml`, `.github/workflows/ci.yml`

## 4. Perilaku saat runtime

Setiap subbagian menjelaskan satu alur: diagram urutan bila alur melibatkan beberapa pihak, lalu langkah, status, dan penanganan kegagalan, sebagaimana diimplementasikan oleh kode.

### 4.1 Autentikasi dan sesi

Permintaan ke API diautentikasi dengan salah satu dari dua cara (`api/app/deps.py`, `get_current_user`):

- **Token API.** Permintaan dengan `Authorization: Bearer rs_…` dinilai hanya berdasarkan token tersebut, meskipun permintaan itu juga membawa cookie sesi.
- **Cookie sesi.** Jika tidak, cookie `rs_session` (pengaturan `RS_SESSION_COOKIE`) harus memuat sesi yang valid.

Selain itu, jawabannya `401 Not authenticated`. Satu-satunya rute yang tidak memerlukan autentikasi adalah `GET /api/health`, `GET /api/auth/config`, `POST /api/auth/login`, `POST /api/auth/logout`, dan dua rute OIDC, di samping dokumen OpenAPI dan penampilnya (§6.1).

**Masuk dengan kata sandi** (`POST /api/auth/login`, `api/app/routers/auth.py`, `login`):

1. Jika `RS_PASSWORD_LOGIN_ENABLED` bernilai false, jawab `403 Password login is disabled`.
2. Cari pengguna berdasarkan e-mail (tanpa membedakan huruf besar dan kecil) dan selalu jalankan verifikasi Argon2, terhadap hash tiruan yang tetap bila akun tidak ada, sehingga waktu respons tidak mengungkap akun mana yang ada (`api/app/security.py`, `verify_password`).
3. Alamat yang tidak dikenal, akun yang terkunci, kata sandi yang salah, dan akun yang dinonaktifkan semuanya mendapat jawaban yang sama, `401 Invalid email or password`.
4. Kata sandi yang salah menambah satu pada `users.failed_logins` dalam satu `UPDATE`, sehingga tebakan paralel masing-masing terhitung. Pada `RS_MAX_FAILED_LOGINS` (bawaan 10), akun dikunci selama `RS_LOCKOUT_MINUTES` (bawaan 15) menit dan penghitung diatur ulang. Audit: `auth.login_failed` atau `auth.lockout`; kata sandi yang dicoba tidak pernah dicatat.
5. Kata sandi yang benar mengosongkan penghitung hanya jika akun masih tidak terkunci pada saat itu, lalu menerbitkan sesi dan mencatat `auth.login`.

**Sesi.** Cookie memuat JWT yang ditandatangani dengan HS256 menggunakan `RS_SECRET_KEY` (`api/app/security.py`, `create_session_token`), dengan klaim `sub` (ID pengguna), `ver` (`session_version` milik pengguna), `iat`, dan `exp` (waktu sekarang ditambah `RS_SESSION_TTL_MINUTES`, bawaan 480). Cookie ditetapkan dengan `HttpOnly`, `SameSite=Lax`, path `/`, `max-age` yang sesuai, dan `Secure` bila `RS_COOKIE_SECURE` bernilai true, atau bila tidak ditetapkan dan `RS_PUBLIC_URL` diawali `https://` (`api/app/sessions.py`, `api/app/config.py`). Tidak ada penyimpanan sesi di sisi server. Pada setiap permintaan, pengguna harus ada, aktif, dan memiliki `session_version` yang sama dengan token; jika tidak, jawabannya `401 Session is no longer valid`.

**Pencabutan.** Menaikkan `users.session_version` mengakhiri setiap sesi pengguna tersebut yang masih berlaku. Hal ini terjadi saat keluar (sehingga pengguna keluar dari semua perangkat), saat kata sandi diganti (sesi saat ini kemudian diterbitkan ulang), dan saat administrator mengubah peran, organisasi, atau status aktif pengguna (`api/app/routers/users.py`).

**Cross-site request forgery (CSRF).** Middleware di `api/app/main.py` menolak setiap permintaan yang bukan `GET`, `HEAD`, atau `OPTIONS` dan tidak memiliki header `X-RiftScope-CSRF: 1` (`403 Missing CSRF header`). Permintaan yang membawa bearer token tanpa cookie sesi dikecualikan, karena tidak membawa kredensial ambien. Middleware yang sama menambahkan `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, dan `Cache-Control: no-store` pada respons yang belum menetapkannya.

**Penggantian kata sandi** (`POST /api/auth/password`). Hanya untuk orang (token API ditolak). Kata sandi baru harus terdiri atas sekurang-kurangnya 12 karakter (`MIN_PASSWORD_LENGTH`). Kata sandi saat ini yang salah dihitung terhadap penguncian yang sama dengan proses masuk yang gagal; akun yang terkunci mendapat `429`.

**Single sign-on (SSO) OIDC** aktif bila `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID`, dan `RS_OIDC_CLIENT_SECRET` semuanya ditetapkan (`Settings.oidc_enabled`).

```mermaid
sequenceDiagram
    autonumber
    actor U as Browser pengguna
    participant API as C-02 api
    participant IdP as Penyedia identitas OIDC
    participant DB as C-01 db
    U->>API: GET /api/auth/oidc/login
    API->>IdP: GET issuer/.well-known/openid-configuration
    API-->>U: 302 ke endpoint authorize, PKCE S256, state dan nonce dalam cookie rs_oidc bertanda tangan
    U->>IdP: autentikasi
    IdP-->>U: 302 ke RS_PUBLIC_URL/api/auth/oidc/callback dengan code
    U->>API: GET /api/auth/oidc/callback
    API->>IdP: tukar code dengan PKCE verifier, terima ID token
    API->>DB: cari pengguna menurut issuer dan subject, atau tautkan, atau buat baru
    alt diterima
        API->>DB: audit auth.login metode sso
        API-->>U: 303 ke RS_PUBLIC_URL/ dengan cookie rs_session
    else ditolak
        API-->>U: 303 ke /login?error=code
    end
```

Diagram ini menunjukkan alur authorization code dengan PKCE: browser dialihkan ke penyedia identitas lalu kembali, dan API menukar code di sisi server sebelum memetakan identitas tersebut ke pengguna lokal.

1. `GET /api/auth/oidc/login` mendaftarkan penyedia di Authlib berdasarkan dokumen discovery milik issuer, menyimpan state, nonce, dan PKCE verifier dalam cookie `rs_oidc` (middleware sesi Starlette, ditandatangani dengan `RS_SECRET_KEY`, berlaku 600 detik, `SameSite=Lax`, `Secure` seperti di atas), lalu mengalihkan dengan scope `RS_OIDC_SCOPES` (bawaan `openid email profile`) dan `code_challenge_method=S256`.
2. Callback menukar code; kegagalan dialihkan ke `/login?error=sso_failed`.
3. `resolve_sso_user` (`api/app/routers/oidc.py`) memetakan klaim ke pengguna dan tidak pernah menaikkan hak akses:
   - akun yang sudah tertaut dengan issuer dan subject yang sama langsung masuk;
   - jika tidak, akun dengan e-mail yang sama hanya ditautkan bila IdP menetapkan `email_verified: true` dan akun tersebut tidak memiliki subject lain (`user.sso_link` di log audit); jika tidak, `sso_email_unverified` atau `sso_account_conflict`;
   - jika tidak, pengguna baru hanya dibuat bila `RS_OIDC_AUTO_PROVISION` bernilai true, token memuat e-mail yang ditandai terverifikasi oleh IdP, peran bawaan (`RS_OIDC_DEFAULT_ROLE`, bawaan `Developer`) bukan `ClientViewer`, lisensi mencakup `sso.provisioning`, dan masih ada seat (kuota pengguna) yang kosong (`user.create`, `via: sso_auto_provision`); jika tidak, `sso_not_provisioned` atau `sso_seat_limit`;
   - akun yang dinonaktifkan ditolak (`account_disabled`).
4. Jika berhasil, API menerbitkan cookie sesi, mencatat `auth.login` dengan `method: sso`, dan mengalihkan ke `RS_PUBLIC_URL/`.

**Token API** (`api/app/api_tokens.py`). Token berupa `rs_` yang diikuti 43 karakter aman-URL (256 bit acak). Token hanya ditampilkan satu kali. Basis data menyimpan hash SHA-256-nya dan prefiks tampilan 11 karakter. Masa berlaku bawaan adalah 90 hari dan paling lama 365 hari; seorang pengguna memiliki paling banyak 25 token aktif. Token bertindak sebagai penggunanya dengan peran pengguna saat ini; token baca-saja hanya dapat mengirim `GET`, `HEAD`, dan `OPTIONS`. Token berhenti berfungsi bila dicabut, kedaluwarsa, atau penggunanya dinonaktifkan; penggantian kata sandi, penguncian akun, atau dinonaktifkannya proses masuk dengan kata sandi tidak memengaruhinya. Token ditolak di setiap rute khusus manusia (`deps.require_human`): menyetujui atau menolak rencana pemindaian atau usulan AI, mempromosikan usulan ke pustaka, menyetujui jadwal atau menjalankannya sekarang, menyetujui surat atau katalog fungsi (serta memutuskan fungsi satu per satu, yang diperiksa di handler), menerima risiko, memberikan izin pengujian destruktif, melanjutkan setelah kill switch, membuat, mengubah, atau menghapus pengguna, membuat token, mengganti kata sandi sendiri, dan menghapus proyek. Membuat token memerlukan seseorang dan fitur lisensi `api_tokens`.

**Alamat klien.** Catatan audit mengambil alamat klien dari `X-Real-IP`, yang ditimpa oleh C-05, dan menggunakan alamat peer soket sebagai cadangan; `X-Forwarded-For` diabaikan (`deps.client_ip`).

**Sumber:** `api/app/deps.py`, `api/app/security.py`, `api/app/sessions.py`, `api/app/main.py` (`csrf_and_headers`, `SessionMiddleware`), `api/app/routers/auth.py`, `api/app/routers/oidc.py`, `api/app/routers/users.py`, `api/app/api_tokens.py`, `api/app/schemas.py` (`LoginIn`, `PasswordChangeIn`), `api/app/config.py`

### 4.2 Otorisasi target (verifikasi kepemilikan dan RoE)

```mermaid
sequenceDiagram
    autonumber
    actor L as Lead
    actor R as Peninjau kedua
    participant API as C-02 api
    participant DB as C-01 db
    participant DNS as Resolver DNS
    participant T as Host target
    L->>API: POST /api/projects (nama, organisasi, jendela)
    API->>DB: status proyek draft
    L->>API: PUT /api/projects/{id}/roe (berkas RoE bertanda tangan)
    API->>DB: dokumen dengan SHA-256, project.roe_document_id
    L->>API: PATCH /api/projects/{id} (roe_signed_by, roe_signed_on)
    L->>API: POST /api/projects/{id}/activate
    API->>DB: status active, CHECK mewajibkan dokumen RoE
    L->>API: POST /api/projects/{id}/targets
    API->>DB: target draft, unverified, token verifikasi
    alt DNS TXT
        L->>API: POST /api/targets/{id}/verify/dns
        API->>DNS: TXT _riftscope.hostname
    else berkas well-known
        L->>API: POST /api/targets/{id}/verify/well-known
        API->>T: GET /.well-known/riftscope-challenge.txt ke alamat yang lolos pemeriksaan kebijakan
    else surat bertanda tangan
        L->>API: PUT /api/targets/{id}/verify/letter
        API->>DB: verifikasi pending_review
        R->>API: POST /api/targets/{id}/verify/letter/approve
        API->>API: peninjau adalah orang, bukan pengunggah atau pendaftar target
    end
    API->>DB: verified dengan metode, waktu, dan pelaku, beserta upaya dan entri audit
    L->>API: POST /api/targets/{id}/ready
    API->>DB: status ready, CHECK mewajibkan verified
    Note over API,DB: gate.evaluate_target kini actionable selama di dalam jendela
```

Diagram ini menunjukkan jalur dari proyek baru hingga target yang dapat ditindaklanjuti: RoE dan penanda tangannya dicatat, proyek diaktifkan, dan kepemilikan setiap target dibuktikan dengan salah satu dari tiga metode sebelum target ditandai ready. Urutan aktivasi proyek dan verifikasi target tidak tetap; gerbang memerlukan keduanya.

**Status** (`api/app/enums.py`):

| Entitas | Status | Aturan |
|---|---|---|
| Proyek (`ProjectStatus`) | `draft`, `active`, `closed` | Aktivasi memerlukan dokumen RoE, penanda tangan, dan tanggal penandatanganan. `closed` bersifat final: proyek yang ditutup tidak dapat diubah, diaktifkan kembali, atau diberi target, dan targetnya dibekukan (`api/app/routers/projects.py`, `api/app/routers/targets.py`) |
| Target (`TargetStatus`) | `draft`, `ready`, `retired` | `ready` mewajibkan `verification_status = verified` (CHECK basis data). `retired` didefinisikan tetapi tidak ada jalur kode yang menetapkannya (OI-12) |
| Kepemilikan (`VerificationStatus`) | `unverified`, `pending`, `pending_review`, `verified`, `revoked` | `verified` mewajibkan `verified_at` dan `verification_method` (CHECK). Pemeriksaan DNS atau well-known yang gagal menetapkan `pending`, kecuali selama ada surat yang menunggu tinjauan, yang berstatus `pending_review` |
| Metode (`VerificationMethod`) | `dns_txt`, `well_known`, `signed_letter` | |

**Langkah verifikasi** (`api/app/verification.py`, `api/app/routers/targets.py`):

1. Setiap target mendapat token verifikasi acak saat dibuat.
2. `dns_txt`: record TXT di `_riftscope.<hostname>` harus memuat token tersebut.
3. `well_known`: `GET <origin>/.well-known/riftscope-challenge.txt` harus menjawab `200` dengan body yang memuat token tersebut (OI-RA-03). Pengambil (fetcher) me-resolve host, menolak alamat privat, loopback, link-local, reserved, dan metadata kecuali diotorisasi oleh proyek (kategori yang sama dengan kebijakan egress pemindaian), hanya terhubung ke alamat yang telah diperiksa, dan membaca paling banyak 4.096 karakter.
4. `signed_letter`: surat yang diunggah (PDF, PNG, JPEG, atau teks, paling besar 15 MB) menempatkan target dalam status `pending_review`. Satu surat dapat mencakup beberapa target dalam proyek (`PUT /api/projects/{id}/verify/letter`). Persetujuan memerlukan `targets:verify`, seseorang (bukan token API), dan peninjau yang tidak mengunggah surat tersebut dan tidak mendaftarkan target mana pun yang dicakupnya.
5. Setiap pemeriksaan, pengajuan, persetujuan, dan pencabutan ditambahkan ke `verification_attempts` dan ke log audit.
6. `POST /api/targets/{id}/ready` (`targets:manage`) menetapkan `ready`; permintaan ini ditolak kecuali target telah terverifikasi.

**Penarikan.** `POST /api/targets/{id}/verification/revoke` menetapkan target ke `draft` dan `revoked` serta memanggil `dispatch.enforce_gate`, sehingga pemindaian yang sedang berjalan pada target itu berakhir pada permintaan berikutnya (di proses lain, dalam satu kali polling eksekutor). Menutup proyek atau menggeser jendelanya memberikan efek yang sama.

**Gerbang** (`api/app/gate.py`, `evaluate_target`) adalah fungsi murni atas target dan proyeknya. Fungsi ini mengembalikan daftar alasan target tidak dapat ditindaklanjuti:

- target adalah aplikasi seluler (tidak pernah dapat ditindaklanjuti: aplikasi dianalisis dari APK-nya, §4.5);
- target tidak berstatus `ready`, atau kepemilikannya tidak `verified`;
- proyek tidak `active`, tidak memiliki dokumen RoE, atau waktunya sebelum `window_start` atau tepat pada atau setelah `window_end`.

`assert_actionable` memunculkan `TargetNotActionable` beserta alasan-alasan tersebut. Rute menjawab `409` dengan `{"message", "reasons"}`; pemindaian yang ditolak saat perencanaan tetap disimpan sebagai `blocked` beserta alasannya dan entri audit `scan.blocked`. `GET /api/targets/{id}/gate` menampilkan keputusan gerbang, dan `POST /api/targets/{id}/preflight` mengujinya tanpa mengirim lalu lintas. Setiap titik pemanggilan tercantum di §2.3.1.

**Sumber:** `api/app/gate.py`, `api/app/verification.py`, `api/app/documents.py` (`ALLOWED_TYPES`, `MAX_BYTES`), `api/app/routers/projects.py`, `api/app/routers/targets.py`, `api/app/models.py` (`Project`, `Target`, `VerificationAttempt`), `api/app/enums.py`

### 4.3 Siklus hidup pemindaian

```mermaid
sequenceDiagram
    autonumber
    actor P as Tester
    actor A as Penyetuju
    participant API as C-02 api
    participant DB as C-01 db
    participant W as Eksekutor C-03
    participant T as Target
    P->>API: POST /api/targets/{id}/scans (profil, intensitas, opsi)
    API->>API: kill switch, fitur lisensi, gerbang, izin destruktif
    API->>DB: pemindaian awaiting_approval dengan rencana dan fingerprint, audit scan.plan
    A->>API: POST /api/scans/{id}/approve (seseorang)
    API->>DB: kunci baris, gerbang, fingerprint, lisensi, izin, kebijakan empat mata
    API->>DB: approved lalu queued, audit scan.approve dan scan.queued
    loop setiap RS_SCAN_POLL_SECONDS
        W->>DB: heartbeat, kill switch, permintaan stop, gerbang pemindaian yang berjalan
        W->>DB: kunci dispatch, pemindaian yang menunggu FOR UPDATE SKIP LOCKED
    end
    W->>DB: pemeriksaan start lolos: running, claimed_by, audit scan.start
    W->>T: tahap: login, crawl, pemeriksaan, mesin melalui proxy ruang lingkup
    W->>DB: log permintaan dan progres langsung selama berjalan
    W->>DB: temuan, cakupan, linimasa, status akhir
    W->>DB: audit scan.executed, notifikasi scan.finished
```

Diagram ini menunjukkan pemindaian pada tata letak root: rencana dibuat oleh satu orang, disetujui oleh seseorang, masuk antrean, diklaim worker pada salah satu polling-nya, dijalankan terhadap target, lalu disimpan. Dengan `RS_SCAN_WORKER=embedded`, API melakukan dispatch saat persetujuan dan menjalankan pemindaian di thread dalam prosesnya sendiri.

**Status** (`api/app/enums.py`, `ScanStatus`). Status akhir adalah `completed`, `rejected`, `cancelled`, `killed`, `failed`, dan `blocked`. `awaiting_triage` adalah nilai lama yang tidak lagi dimasuki (migrasi `0012`).

```mermaid
flowchart LR
    plan(("rencana")) -- "gerbang terbuka" --> AA["awaiting_approval"]
    plan -- "gerbang tertutup" --> BL["blocked"]
    AA -- "setujui" --> AP["approved"]
    AA -- "tolak" --> RJ["rejected"]
    AA -- "gerbang tertutup atau rencana berubah" --> BL
    AP -- "slot dan target bebas" --> RU["running"]
    AP -- "tidak ada slot, target sibuk,<br/>atau worker eksternal" --> QU["queued"]
    AP -- "kill switch" --> KI["killed"]
    QU -- "diklaim" --> RU
    QU -- "gerbang, lisensi, perubahan rencana,<br/>atau persetujuan terlalu lama" --> BL
    QU -- "kill switch" --> KI
    QU -- "Stop" --> CA["cancelled"]
    RU -- "rencana dijalankan, mungkin sebagian" --> CO["completed"]
    RU -- "kill switch" --> KI
    RU -- "Stop, atau otorisasi ditarik" --> CA
    RU -- "tidak ada jawaban, galat, terputus" --> FA["failed"]
```

Diagram ini menunjukkan setiap transisi status pemindaian beserta penyebabnya.

**Langkah.**

1. **Rencana** (`scans:run`, token API diizinkan). Ditolak dengan `409` selama kill switch aktif. Lisensi harus mencakup `scan`, ditambah `focus`, `scan.nuclei`, `scan.zap`, atau `scan.destructive` bila rencana menggunakannya, serta `scan.authenticated` bila target memiliki kredensial (`entitlements.plan_features`). Gerbang ditanyai (§4.2). Rencana destruktif memerlukan izin proyek. Planner deterministik (`api/app/scanning/planner.py`, `build_plan`) mengubah profil (`quick`, `full`, `focus`), intensitas (`passive`, `active`, `thorough`; `safe` dibaca sebagai `active`), dan opsi menjadi kelas uji, batas bawah tingkat keparahan, dan perkiraan jumlah permintaan, sambil membekukan laju, anggaran, batas waktu, dan User-Agent dari Scan configuration ke dalam rencana. `plan_basis.stamp` menambahkan fingerprint atas hal-hal yang tidak dibekukan rencana: daftar probe, aturan header, pengaturan dan kredensial target, izin jaringan proyek, serta templat Nuclei. Rencana yang tidak berisi apa pun untuk dijalankan ditolak dengan `422`.
2. **Persetujuan** (`scans:run`, seseorang). Baris dikunci agar dua keputusan tidak saling bertumpang tindih. Persetujuan ditolak bila kill switch aktif, gerbang tertutup (pemindaian menjadi `blocked`), fingerprint tidak lagi cocok (`blocked`, "This plan no longer says what would run"), lisensi tidak lagi mencakupnya, atau izin destruktif telah dicabut. Bila kebijakan persetujuan meminta orang kedua (`second_approver`: `off` secara bawaan, `destructive`, atau `always`), pembuat rencana tidak dapat menyetujui rencananya sendiri (`403`). **Penolakan** menetapkan `rejected`.
3. **Antrean.** `dispatch.submit` langsung memulai pemindaian (embedded, slot bebas) atau menandainya `queued` (audit `scan.queued` beserta alasannya).
4. **Mulai.** Setiap putaran dispatch (`dispatch._claim`) mengambil advisory lock berlingkup transaksi dan membaca pemindaian yang menunggu, dimulai dari persetujuan tertua, dengan `FOR UPDATE SKIP LOCKED`. Pemindaian hanya dimulai jika: disetujui dalam `RS_SCAN_APPROVAL_MAX_AGE_HOURS` (bawaan 24; jika tidak, `blocked` "Approved too long ago"); pemindaian yang sedang berjalan kurang dari `min(Scan configuration max_concurrent_scans, license concurrent_scans)` (bawaan 2, paling banyak 20); tidak ada pemindaian lain dan tidak ada uji ulang dari proses ini yang berjalan pada target yang sama; serta gerbang, izin destruktif, lisensi, dan fingerprint semuanya masih terpenuhi (jika tidak, `blocked`, audit `scan.blocked`).
5. **Eksekusi** (`api/app/scanning/runner.py`). Eksekusi membaca semua yang diperlukannya, melepaskan koneksi basis datanya, lalu melalui tahap-tahap tetap (`api/app/scanning/stages.py`): login (target dengan kredensial), crawl (bila direncanakan), setiap pemeriksaan bawaan, setiap mesin eksternal, setiap kelas destruktif (hanya pemindaian dua kunci), dan penyimpanan. Setiap permintaan dicatat di `scan_requests`; progres langsung dipublikasikan ke `scan_live_progress`. §4.4 menjelaskan pemeriksaan yang dilalui setiap permintaan.
6. **Penyimpanan.** Temuan dinormalisasi, disaring menurut batas bawah tingkat keparahan, dideduplikasi berdasarkan fingerprint (`sha256` dari target, endpoint, parameter, dan CWE), lalu disisipkan atau diperbarui; tingkat keparahan yang dikonfirmasi manusia dipertahankan, dan temuan yang ditutup sebagai diperbaiki tetapi terlihat lagi dibuka kembali. Cakupan per pemeriksaan, linimasa, dan ringkasan perubahan disimpan pada pemindaian.
7. **Selesai.** Eksekutor mencatat `scan.executed`, menjalankan hook penyelesaian (notifikasi `scan.finished`, §4.10), dan melakukan dispatch atas pemindaian berikutnya yang menunggu.

**Penanganan kegagalan** (`api/app/scanning/runner.py`, `api/app/scanning/dispatch.py`, `api/app/scanning/monitor.py`):

| Penyebab | Status akhir | Temuan yang sudah ada |
|---|---|---|
| Kill switch | `killed` | Dipertahankan |
| Stop atas satu pemindaian | `cancelled` | Dipertahankan |
| Otorisasi ditarik atau jendela tertutup (penolakan gerbang saat berjalan) | `cancelled` | Dipertahankan |
| Anggaran permintaan tercapai, sebuah pemeriksaan, crawl, atau mesin gagal, atau sebuah mesin mencapai batas waktunya | `completed` dengan `partial_reason` | Dipertahankan |
| Eksekutor sedang dimatikan (`SIGTERM`), atau tidak dapat membaca kill switch selama masa tenggang | `failed`, terputus (interrupted) | Dipertahankan |
| Target tidak menjawab apa pun, atau login gagal | `failed` | Tidak ada yang dapat dipertahankan |
| Eksekutor mati (dimatikan paksa, crash, host hilang) | `failed`, terputus, ditetapkan oleh reaper | Hilang; log permintaan dan tahap hingga laporan terakhir tetap ada |

- **Heartbeat dan reaper.** Setiap eksekutor menulis baris ke `scan_executors` pada setiap polling (`RS_SCAN_POLL_SECONDS`, bawaan 2). Setiap 30 detik, eksekutor menutup pemindaian yang thread-nya berakhir tanpa mencatatnya, dan membereskan (reap) pemindaian yang sedang berjalan milik eksekutor yang diam lebih lama daripada `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` (bawaan 180), yang dinyatakan hilang pada pemeriksaan kedua. Sweep per menit milik API juga melakukan reap, sehingga satu-satunya worker yang mati tetap terdeteksi (`api/app/sweeps.py`).
- **Dead-man's switch.** Bila eksekutor tidak membaca kill switch dan permintaan stop selama `RS_SCAN_SIGNAL_GRACE_SECONDS` (bawaan 60, tidak pernah kurang dari lima kali polling), pemindaiannya berakhir dengan sendirinya. Eksekutor menolak untuk berjalan bila masa tenggang itu tidak lebih pendek daripada batas waktu eksekutor, atau bernilai nol dengan worker eksternal (`Settings.scan_executor_problem`).
- **Pengurasan (drain).** Saat menerima `SIGTERM`, eksekutor tidak memulai apa pun lagi, meminta pemindaiannya berakhir pada permintaan berikutnya, dan menunggu `RS_SCAN_SHUTDOWN_GRACE_SECONDS` (bawaan 20) agar pemindaian tersebut menyimpan apa yang telah ditemukannya.
- **Pemulihan setelah restart.** Saat mulai berjalan, eksekutor menandai pemindaian yang pernah diklaimnya dan tertinggal dalam keadaan berjalan sebagai `failed` (terputus); pemindaian yang mengantre dipertahankan (`runner.recover_interrupted`). Worker menolak untuk berjalan dengan `RS_SCAN_WORKER_ID` yang sedang dilaporkan oleh worker lain yang masih aktif.
- **Pemantauan.** `GET /api/system/scan-monitor` (`scans:run`) mengembalikan eksekutor, antrean, pemindaian yang berjalan, hasil terbaru, dan peringatan (`no_executor`, `executor_lost`, `executor_late`, `scan_stalled`, `queue_waiting`, `kill_switch`); dengan `?strict=true`, rute ini menjawab `503` selama ada peringatan `danger`.

**Stop** (`POST /api/scans/{id}/stop`, `scans:run`, token API diizinkan). Pemindaian yang menunggu langsung dibatalkan. Untuk pemindaian yang sedang berjalan, `scans.stop_requested` disimpan dan sinyal di dalam proses ditetapkan; pemindaian berakhir pada permintaan berikutnya (di worker, dalam satu kali polling). Pemindaian yang eksekutornya sudah tidak ada langsung ditutup.

**Jadwal** (`api/app/scanning/schedules.py`). Jadwal menjalankan pemindaian Quick atau Full yang tidak merusak terhadap satu target setiap N jam, setiap hari, atau setiap minggu pada waktu UTC tertentu. Jadwal hanya terpicu di bawah persetujuan tetap (standing approval) yang dicatat oleh seseorang; mengubah apa yang dijalankan atau kapan dijalankan menghapus persetujuan tersebut, dan kebijakan penyetuju kedua berlaku. Eksekutor memeriksa jadwal yang jatuh tempo setiap `RS_SCHEDULE_TICK_SECONDS` (bawaan 30). Setiap pemicuan membuat pemindaian biasa yang sudah disetujui, yang melalui antrean dan pemeriksaan saat mulai. Pemicuan dilewati, dengan alasannya dicatat, bila kill switch aktif, gerbang gagal, eksekusi sebelumnya belum selesai, lisensi tidak lagi mencakupnya, atau persetujuan tetap tidak lagi sesuai dengan rencana (`approved_basis`). Pemicuan yang ditemukan terlambat lebih dari `RS_SCHEDULE_MISFIRE_GRACE_HOURS` (bawaan 6) dicatat sebagai terlewat. Jadwal menonaktifkan dirinya sendiri bila jendela proyeknya telah tertutup.

#### 4.3.1 Kill switch (penghenti darurat)

| Aspek | Perilaku | Kode |
|---|---|---|
| Mengaktifkan | `POST /api/system/kill-switch` dengan alasan (`scans:run`; token API diizinkan). Menetapkan `system_state.scanning_halted`, menetapkan event penghentian di dalam proses, mengakhiri setiap pemindaian `approved` atau `queued` sebagai `killed`, audit `killswitch.engage` | `api/app/routers/system.py` (`engage_kill_switch`), `api/app/scanning/killswitch.py` (`halt`), `api/app/scanning/dispatch.py` (`halt_waiting`) |
| Efek pada pemindaian yang berjalan | Klien berlingkup memeriksa penghentian sebelum setiap permintaan dan selama menunggu pembatas laju; proxy ruang lingkup memeriksanya setiap 0,5 detik dan menutup tunnel yang terbuka; Nuclei dan ZAP dihentikan. Pemindaian yang dijalankan worker mengetahui penghentian dalam satu kali polling, karena status switch disampaikan melalui basis data | `api/app/scanning/transport.py` (`_halt_guard`), `api/app/scanning/egress_proxy.py` (`HALT_POLL`), `api/app/scanning/dispatch.py` (`sync_signals`), `api/app/scanning/killswitch.py` (`mirror_from_db`) |
| Selama aktif | Perencanaan dan persetujuan menjawab `409`; tidak ada yang di-dispatch (setiap putaran kembali mengakhiri pemindaian yang menunggu); jadwal dilewati; uji ulang dan uji login ditolak | `api/app/routers/scans.py`, `api/app/scanning/dispatch.py` (`_claim`), `api/app/scanning/schedules.py`, `api/app/routers/targets.py` |
| Melanjutkan | `POST /api/system/resume` (`scans:run`, seseorang). Menghapus penanda, audit `killswitch.resume`. Pemindaian yang dihentikan paksa tidak dimulai ulang: masing-masing memerlukan rencana dan persetujuan baru | `api/app/routers/system.py` (`resume_scanning`), `api/app/scanning/killswitch.py` (`resume`) |
| Lisensi | Tidak pernah dibatasi | `api/app/entitlements.py` (`ALWAYS_ON`) |

#### 4.3.2 Opt-in pengujian destruktif

Kelas uji destruktif (`DestructiveClass`: `active_sql_injection`, `brute_force`, `command_injection`, `file_upload_abuse`) tidak pernah menjadi bagian dari profil normal. Kelas ini memerlukan dua kunci:

1. **Izin proyek.** `POST /api/projects/{id}/destructive-authorization` (`projects:manage`, seseorang, fitur lisensi `scan.destructive`), ditolak untuk proyek yang ditutup dan kecuali dokumen RoE, penanda tangan, serta tanggal penandatanganan sudah tersimpan. Basis data juga menolak `allow_destructive` tanpa dokumen RoE (`ck_project_destructive_requires_roe`). Mengganti dokumen RoE mencabut izin tersebut. `DELETE` pada jalur yang sama juga mencabutnya; pemindaian yang sudah berjalan tetap memegang izin yang dimilikinya saat dimulai.
2. **Opt-in per pemindaian.** `destructive: true` dalam permintaan rencana.

Keduanya diperiksa saat perencanaan, persetujuan, dan dimulainya pemindaian. Eksekusi menetapkan `allow_destructive = scan.destructive and project.allow_destructive`; hanya dengan itu klien berlingkup (dan proxy ruang lingkup untuk HTTP biasa) mengizinkan `POST`, `PUT`, `DELETE`, dan `PATCH`. Aturan ruang lingkup, jendela, dan alamat tidak berubah. Pada build ini setiap pemeriksaan destruktif adalah stub kosong yang ditandai `@stub`: pemindaian dua kunci tidak mengirim lalu lintas destruktif, dan rencana serta linimasa menyatakan "not implemented in this build — nothing was sent" (`api/app/scanning/destructive.py`). Penerapan yang mengimplementasikan suatu kelas melakukannya di dalam kode, untuk teknik yang diotorisasi oleh RoE-nya.

**Sumber:** `api/app/routers/scans.py` (`plan_scan`, `approve_scan`, `reject_scan`, `stop_scan`), `api/app/scanning/planner.py`, `api/app/scanning/plan_basis.py`, `api/app/scanning/dispatch.py`, `api/app/scanning/runner.py`, `api/app/scanning/stages.py`, `api/app/scanning/monitor.py`, `api/app/scanning/killswitch.py`, `api/app/scanning/schedules.py`, `api/app/scanning/settings.py` (`ScanSettings`), `api/app/scanning/destructive.py`, `api/app/routers/system.py`, `api/app/routers/projects.py`, `api/app/worker.py`, `api/app/config.py`, `api/app/enums.py`, `docs/scan-flow.md`

### 4.4 Penegakan ruang lingkup dan proxy keluar

```mermaid
sequenceDiagram
    autonumber
    participant R as Thread pemindaian
    participant C as ScopedHttpClient
    participant P as EgressProxy 127.0.0.1
    participant E as Nuclei atau ZAP
    participant D as Resolver DNS
    participant T as Target
    R->>C: permintaan untuk pemeriksaan bawaan
    C->>C: penghentian, tautan logout dan tautan aksi, metode, jalur yang dikecualikan
    C->>D: resolve host, jawaban dipakai ulang selama 30 detik
    C->>C: policy.evaluate host, port, jendela, alamat
    C->>C: anggaran permintaan, pembatas laju, cek penghentian lagi
    C->>T: terhubung ke alamat yang telah diperiksa, tenggat, body dibatasi
    T-->>C: respons, dicatat di scan_requests
    R->>P: buka ProxyThread untuk satu eksekusi mesin
    R->>E: jalankan mesin yang diarahkan ke proxy
    E->>P: CONNECT host:port, atau permintaan HTTP bentuk absolut
    P->>D: resolve host, jawaban dipakai ulang selama 30 detik
    P->>P: policy.evaluate, dan pada HTTP biasa metode serta jalur yang dikecualikan
    alt diizinkan
        P->>T: terhubung ke alamat yang telah diperiksa dan meneruskan
    else ditolak
        P-->>E: 403 Blocked by RiftScope egress policy
    end
    R->>P: mesin selesai, hentikan proxy, baca penolakan
```

Diagram ini menunjukkan dua jalur yang ditempuh lalu lintas pemindaian, yaitu klien bawaan dan proxy ruang lingkup yang digunakan mesin eksternal, serta pemeriksaan yang dilalui setiap permintaan sebelum koneksi dibuka.

**Kebijakan egress** (`api/app/scanning/policy.py`, `evaluate`) adalah fungsi murni. Konteksnya (`EgressContext`) dibangun per pemindaian hanya dari target dan proyeknya (`runner.build_context`):

| Aturan | Diizinkan bila | Alasan penolakan (contoh) |
|---|---|---|
| Host | Host sama dengan hostname target, dibandingkan dalam huruf kecil tanpa titik di akhir. Satu pemindaian memiliki tepat satu host dalam ruang lingkup | "… is not in the project scope" |
| Port | Port adalah port milik target itu sendiri, 80, atau 443 (`scope_ports`) | "port 22 on … is not in the project scope" |
| Jendela | `window_start <= now < window_end` | "outside the authorization window" |
| Resolusi | Host ter-resolve ke sekurang-kurangnya satu alamat | "… did not resolve to any address" |
| Alamat privat | Tidak ada alamat hasil resolve yang berupa loopback, link-local, privat (RFC 1918, IPv6 unique-local, `fec0::/10`), reserved, multicast, unspecified, atau alamat lain yang bukan global (termasuk ruang bersama `100.64.0.0/10`), kecuali proyek menetapkan `allow_private_ips` | "private address 10.0.0.5 is blocked (RoE does not authorize it)" |
| Alamat metadata | Tidak ada alamat hasil resolve yang berupa alamat metadata atau platform cloud (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `169.254.170.2`, `169.254.170.23`, `fd00:ec2::23`, `168.63.129.16`), kecuali proyek menetapkan `allow_metadata_ip`. `allow_private_ips` tidak mencakup alamat-alamat ini | "cloud metadata address … is blocked" |

Alamat IPv4 yang ditulis sebagai IPv6 berpemetaan IPv4 (IPv4-mapped) dinilai sebagai alamat IPv4 tersebut. Setiap alasan yang berlaku dikumpulkan; satu alasan saja sudah cukup untuk menolak koneksi.

**Klien bawaan** (`api/app/scanning/transport.py`, `ScopedHttpClient`). Pemeriksaan, crawl, login, dan handshake TLS semuanya mengirim melalui klien ini. Untuk setiap permintaan:

1. Tolak bila pemindaian dihentikan: kill switch, Stop, otorisasi ditarik, eksekutor berhenti, atau dead-man's switch (`_halt_guard`).
2. Lewati tautan logout, serta tautan yang melakukan suatu aksi setiap kali diminta kecuali pemindaian memiliki otorisasi destruktif.
3. Izinkan hanya `GET`, `HEAD`, dan `OPTIONS`, atau `POST`, `PUT`, `DELETE`, `PATCH` dengan otorisasi destruktif (§4.3.2).
4. Tolak jalur yang dikecualikan oleh pengaturan target.
5. Resolve host (jawaban disimpan selama 30 detik, `RESOLVE_TTL`) dan terapkan kebijakan dengan alamat hasil resolve dan port.
6. Tolak setelah anggaran permintaan rencana (`max_requests_per_scan`, bawaan 5.000) habis.
7. Tunggu pembatas laju per target (dapat diinterupsi oleh penghentian), lalu periksa penghentian sekali lagi.
8. Hanya terhubung ke alamat yang telah diperiksa (`pinned_send`): URL ditulis ulang ke alamat tersebut, `Host` dan SNI membawa nama host, pengalihan tidak diikuti, tenggat waktu nyata (wall-clock) membatasi pertukaran, dan body dibaca hingga batas tertentu. Koneksi yang dipertahankan hanya dipakai ulang untuk nama dan alamat terperiksa yang sama, dan hanya untuk permintaan aman tanpa body.
9. Catat permintaan, dengan kredensial yang dihapus, di `scan_requests`.

Bila lingkungan merutekan suatu URL melalui proxy HTTP keluar, koneksi tidak dapat dipatok (proxy itulah yang me-resolve nama), dan pemeriksaan TLS melaporkan dirinya sebagai tidak selesai.

**Proxy ruang lingkup** (`api/app/scanning/egress_proxy.py`, `EgressProxy`), dijalankan per eksekusi mesin di dalam eksekutor (§3.1.1):

- `CONNECT host:port` ditolak dengan `403` kecuali kebijakan mengizinkan host, port, dan setiap alamat hasil resolve; tunnel yang diizinkan menuju alamat yang telah diperiksa (masing-masing dicoba selama 10 detik).
- Permintaan HTTP biasa bentuk absolut melewati kebijakan yang sama, lalu aturan metode dan jalur yang dikecualikan, dan diteruskan dengan `Host` yang dipatok. Body dibatasi 8 MB dan header 200 baris.
- Selama koneksi terbuka, proxy memeriksa penghentian setiap 0,5 detik dan menutup koneksi tersebut bila pemindaian dihentikan. Pertukaran yang menganggur selama 120 detik ditutup.
- Setiap penolakan dihitung (500 yang pertama disimpan kata demi kata) dan dilaporkan dalam cakupan pemindaian, sehingga upaya mesin di luar ruang lingkup terlihat, tidak senyap.

Di dalam tunnel `CONNECT`, proxy hanya melihat host dan port. Di sana, yang menjaga mesin tetap tidak merusak dan di dalam rencana adalah konfigurasinya:

| Mesin | Konfigurasi yang menahannya dalam ruang lingkup | Kode |
|---|---|---|
| Nuclei | `-proxy <scope proxy>`; `-pt http`; hanya templat yang lolos penyaringan (tanpa blok protokol non-HTTP, tanpa port di luar ruang lingkup, tanpa helper berkas, permintaan `GET`/`HEAD`/`OPTIONS` kecuali destruktif, tanpa tag `intrusive`, `dos`, atau `fuzz`); `-etags intrusive,dos,fuzz`; `-dast=false`; `-no-interactsh`; `-disable-update-check`; `-rate-limit` dan `-timeout` dari rencana; header diberikan dalam berkas, bukan di baris perintah | `api/app/scanning/engines.py`, `api/app/scanning/nuclei_screen.py` |
| ZAP | Dijalankan satu kali per pemindaian dengan `-cmd -silent` (tanpa pemeriksaan pembaruan atau telemetri); setiap permintaan melalui proxy ruang lingkup (`network.connection.httpProxy.*`); spider yang mengikuti tautan dan formulir GET ditambah pemindai pasif, tanpa pemindaian aktif; laju rencana (sekurang-kurangnya satu permintaan per detik) dan batas waktu ZAP (bawaan 900 detik) | `api/app/scanning/engines.py` (perintah ZAP), `api/app/scanning/zap.py` |

Kedua mesin berjalan sebagai subproses dengan lingkungan minimal dan direktori kerja privat yang dihapus setelahnya; direktori yang ditinggalkan oleh proses yang dimatikan paksa dihapus saat eksekutor mulai berjalan (`api/app/workdirs.py`).

**Lalu lintas ke target di luar jalur ini.** Tiga rute API mengirim lalu lintas ke target dari C-02 sendiri, bahkan ketika C-03 yang mengeksekusi pemindaian: uji ulang (`POST /api/findings/{id}/retest`, dijalankan di thread proses API), uji login (`POST /api/targets/{id}/auth/test`), dan pemeriksaan kepemilikan well-known. Uji ulang dan uji login melewati gerbang, kill switch, dan kebijakan egress yang sama. Pemeriksaan well-known dijalankan sebelum target terverifikasi, sehingga tidak melewati gerbang maupun kill switch; pemeriksaan ini hanya menerapkan aturan alamat di §4.2 (OI-03, OI-RA-06). MobSF (C-04) sama sekali tidak berada di belakang proxy ruang lingkup; tata letak root mengisolasinya di jaringan internal.

**Sumber:** `api/app/scanning/policy.py`, `api/app/scanning/transport.py` (`ScopedHttpClient`, `_vet`, `pinned_send`, `RESOLVE_TTL`), `api/app/scanning/egress_proxy.py`, `api/app/scanning/proxy_thread.py`, `api/app/scanning/runner.py` (`build_context`, `_run_engines`), `api/app/scanning/engines.py`, `api/app/scanning/nuclei_screen.py`, `api/app/scanning/zap.py`, `api/app/scanning/settings.py`, `api/app/scanning/retest.py`, `api/app/routers/targets.py`, `api/app/verification.py`, `api/app/workdirs.py`

### 4.5 Analisis aplikasi seluler (APK)

```mermaid
sequenceDiagram
    autonumber
    actor P as Tester atau Lead
    participant API as C-02 api
    participant DB as C-01 db
    participant V as Volume konten
    participant W as Eksekutor C-03
    participant M as C-04 mobsf
    participant AI as Lapisan AI
    P->>API: POST /api/uploads, lalu PUT per bagian (atau kirim berkas utuh)
    P->>API: POST /api/projects/{id}/apk atau /api/targets/{id}/apk
    API->>API: fitur lisensi mobile, izin, batas target aktif untuk aplikasi baru
    API->>API: analisis statis bawaan, paling banyak 2 sekaligus, dibatasi waktu
    API->>DB: baris apk_analyses, temuan di-upsert dengan mesin apk, audit
    API->>V: simpan APK sebagai apk-jobs/analysis-id bila ada tahap yang akan berjalan
    API->>DB: job_status queued
    W->>DB: klaim pekerjaan FOR UPDATE SKIP LOCKED, satu per satu
    W->>M: upload, scan, report_json, delete_scan
    W->>W: jadx dan apktool dengan batas waktu, heap, dan disk
    W->>AI: cuplikan kode terpilih untuk ditinjau
    AI-->>DB: usulan pending untuk disetujui seseorang
    W->>DB: status tahap, temuan MobSF, endpoint, cuplikan
    W->>V: hapus APK
```

Diagram ini menunjukkan dua bagian analisis APK: pemeriksaan bawaan menjawab unggahan di dalam permintaan, dan tahap-tahap yang lebih lambat berjalan kemudian sebagai pekerjaan di eksekutor pemindaian, setelah itu berkas dihapus.

1. **Unggahan.** Berkas tiba secara utuh (`file`, paling besar `RS_APK_MAX_MB`, bawaan 200, paling besar 500) atau sebagai unggahan per bagian yang telah selesai (§5.5). `POST /api/projects/{id}/apk` membuat target aplikasi seluler baru, yang memerlukan `scans:run` ditambah `targets:manage` serta slot target aktif yang masih kosong (bila proyek sudah memiliki aplikasi tersebut, unggahan dianalisis sebagai build berikutnya cukup dengan `scans:run`); `POST /api/targets/{id}/apk` menambahkan build ke aplikasi yang sudah ada (`scans:run`). Keduanya memerlukan fitur lisensi `mobile`. Nama paket yang dibaca dari APK menjadi nama target.
2. **Analisis bawaan** (`api/app/apk/analyzer.py`, `analyze`). Analisis berjalan di thread pekerja milik API, paling banyak dua sekaligus per proses (`MAX_CONCURRENT`), dalam batas `RS_APK_ANALYSIS_SECONDS` (bawaan 120). Berkas diperlakukan sebagai masukan yang berbahaya: setiap pembacaan dibatasi per entri dan secara total, bagian yang tidak dapat dibaca membuat pemeriksaannya *tidak lengkap*, dan hanya berkas yang sama sekali bukan APK yang dianggap galat. Pemeriksaan mencakup manifes, keamanan jaringan, penandatanganan, rahasia (disamarkan), pola kode, dan komponen pihak ketiga yang dicocokkan dengan feed CVE yang diimpor.
3. **Penyimpanan** (`api/app/apk/service.py`). Temuan melalui upsert yang sama dengan temuan pemindaian: dideduplikasi berdasarkan fingerprint, tingkat keparahan yang dikonfirmasi manusia dipertahankan, dan temuan yang sudah diperbaiki tetapi muncul lagi dibuka kembali. Apa yang tidak lagi ditunjukkan oleh build baru dicantumkan, tetapi tidak pernah ditutup secara otomatis. Hanya SHA-256 berkas dan hasilnya yang disimpan.
4. **Antrekan analisis mendalam** (`api/app/apk/pipeline.py`, `enqueue`). Bila ada tahap yang dikonfigurasi, APK dipindahkan ke `RS_OFFLINE_DATA_DIR/apk-jobs/` dan pekerjaannya berstatus `queued`; jika tidak, berkas dibuang.
5. **Jalankan pekerjaan** di eksekutor (C-03, atau C-02 bila embedded): satu pekerjaan pada satu waktu per eksekutor (`MAX_PARALLEL = 1`), paling banyak dua percobaan (`MAX_ATTEMPTS = 2`). Tahap-tahapnya independen; tahap yang tidak dikonfigurasi atau tidak terpasang berstatus `unavailable` beserta alasannya, tahap yang gagal berstatus `failed`, dan tahap lainnya tetap berjalan.
   - **MobSF** (`api/app/apk/mobsf.py`): bila `RS_MOBSF_URL` dan `RS_MOBSF_API_KEY` ditetapkan, APK diunggah (`POST /api/v1/upload`), dipindai (`/api/v1/scan`), laporan JSON-nya dibaca (`/api/v1/report_json`), dan pemindaiannya dihapus (`/api/v1/delete_scan`) kecuali `RS_MOBSF_KEEP_SCANS=true`; dibatasi oleh `RS_MOBSF_TIMEOUT_SECONDS` (1800).
   - **Dekompilasi** (`api/app/apk/decompile.py`): jadx dan apktool berjalan sebagai subproses dengan `RS_APK_DECOMPILE_SECONDS` (900), heap `RS_APK_DECOMPILE_MEMORY_MB` (2048), dan disk `RS_APK_DECOMPILE_DISK_MB` (4096), di direktori privat yang dihapus setelahnya. Kelas milik aplikasi itu sendiri diurutkan menurut kode yang relevan bagi keamanan, dan `RS_APK_REVIEW_MAX_FILES` (40) teratas disimpan sebagai cuplikan bernomor yang disamarkan, masing-masing hingga `RS_APK_REVIEW_FILE_CHARS` (6000) karakter. Jalur API dari klien aplikasi dikumpulkan sebagai endpoint.
   - **Tinjauan AI** (`api/app/ai/agents/apk_review.py`): cuplikan dikirim ke lapisan AI, yang mengusulkan temuan yang terkait dengan berkas dan baris tertentu (§4.6). Dengan model yang di-hosting, hal ini hanya terjadi bila `RS_APK_REVIEW_HOSTED=true`; seseorang selalu dapat memintanya untuk satu build.
6. **Akhir.** APK dihapus saat pekerjaan selesai, gagal, atau dihentikan. Saat mulai berjalan, eksekutor memulai ulang pekerjaannya yang terputus satu kali bila berkasnya masih ada, dan menghapus berkas yatim yang berumur lebih dari enam jam (`pipeline.recover`, `pipeline.sweep_files`).

Tidak ada bagian alur ini yang memasang atau menjalankan aplikasi, dan tidak ada yang dikirim ke backend aplikasi: target aplikasi seluler tidak pernah lolos gerbang. Endpoint yang disebut aplikasi hanya dicantumkan; tester dapat mengirim jalur-jalur sebuah host ke katalog fungsi salah satu target web atau API milik proyek itu sendiri, tempat jalur tersebut disetujui seperti spesifikasi lainnya (§6.3, IF-46).

**Sumber:** `api/app/routers/apk.py` (`MAX_CONCURRENT`, `upload_apk`), `api/app/apk/analyzer.py`, `api/app/apk/service.py`, `api/app/apk/pipeline.py` (`enqueue`, `dispatch`, `recover`, `sweep_files`, `MAX_PARALLEL`, `MAX_ATTEMPTS`), `api/app/apk/mobsf.py`, `api/app/apk/decompile.py`, `api/app/ai/agents/apk_review.py`, `api/app/config.py`, `api/app/gate.py`

### 4.6 Bantuan AI

```mermaid
sequenceDiagram
    autonumber
    actor U as Pengusul
    actor A as Penyetuju
    participant API as C-02 api
    participant M as Endpoint model
    participant DB as C-01 db
    U->>API: POST /api/ai/proposals (agen, subjek)
    API->>API: mode efektif, kumpulkan subjek, redaksi, samarkan kredensial, pagari data
    alt proposer bawaan
        API->>API: usulan deterministik
    else model self-hosted atau di-hosting
        API->>M: prompt, dibatasi waktu
        M-->>API: objek JSON
    end
    API->>API: validasi terhadap skema agen
    API->>DB: baris ai_proposals pending, audit
    A->>API: POST /api/ai/proposals/{id}/approve (seseorang)
    API->>DB: kunci baris, masih pending, subjek tidak berubah
    API->>DB: agent.apply melalui perubahan biasa yang dijaga gerbang, usulan diterapkan, audit ai.approve
```

Diagram ini menunjukkan bahwa jawaban model hanya menjadi usulan yang tersimpan, dan bahwa usulan itu baru diterapkan setelah disetujui secara terpisah oleh seseorang, melalui jalur kode yang sama dengan perubahan manual.

**Mode** (`api/app/ai/providers/__init__.py`, `current_mode`; `api/app/ai/service.py`, `_effective_mode`):

| `RS_AI_MODE` | Perilaku |
|---|---|
| `heuristic` (bawaan) | Proposer deterministik bawaan. Tanpa model, tanpa jaringan. Selalu tersedia, apa pun lisensinya |
| `self_hosted` | Endpoint yang kompatibel dengan OpenAI di `RS_AI_BASE_URL` (`POST …/chat/completions`, temperature 0, meminta objek JSON). Ditolak bila `RS_AI_BASE_URL` tidak ditetapkan |
| `anthropic` | Model yang di-hosting `RS_AI_MODEL` (bawaan `claude-opus-5-5`) dengan `RS_AI_API_KEY`, melalui paket opsional `anthropic` (OI-02). Ditolak bila `RS_AIR_GAPPED=true` |
| `disabled`, atau `RS_AI_ENABLED=false` | Lapisan dimatikan; usulan ditolak |

Mode berbasis model hanya digunakan bila lisensi mencakup `ai.models`; jika tidak, usulan kembali menggunakan proposer bawaan. Satu panggilan model dibatasi oleh `RS_AI_TIMEOUT_S` (60) dan satu usulan oleh `RS_AI_TOTAL_TIMEOUT_S` (240).

**Agen** (`api/app/ai/agents/`, `REGISTRY`) dan efek persetujuan atas usulannya:

| Agen | Subjek | Yang diterapkan oleh persetujuan |
|---|---|---|
| `spec` | Katalog fungsi yang masih pending dari suatu spesifikasi | Menyetujui atau mengecualikan setiap fungsi yang pending, dengan tingkat sensitivitas data; fungsi yang sudah diputuskan orang tidak diubah |
| `planner` | Sebuah target | Membuat rencana pemindaian berstatus `awaiting_approval`; pemindaian tetap memerlukan persetujuannya sendiri (§4.3) |
| `triage` | Sebuah temuan | Vektor CVSS v4.0, tingkat keyakinan, dan prioritas; skor dan tingkat keparahan dihitung ulang oleh kalkulator deterministik, melalui jalur yang sama dengan "confirm severity" oleh seseorang; tidak pernah menimpa tingkat keparahan yang telah dikonfirmasi |
| `remediation` | Sebuah temuan | Menambahkan perbaikan ke catatan temuan tersebut. Memasukkannya ke pustaka resolusi bersama adalah tindakan terpisah (`POST …/promote`, `system:manage`) |
| `reporter` | Sebuah proyek | Draf ringkasan eksekutif dari data agregat saja; tidak ada yang diubah |
| `compliance` | Sebuah temuan | Menulis pemetaan kontrol (pengenal di luar katalog di `api/app/compliance.py` dibuang sebelum disimpan) |
| `apk_review` | Sebuah analisis APK | Mengajukan temuan yang diusulkan pada target aplikasi; bukti yang disimpan adalah baris dari salinan kode milik RiftScope sendiri, dan temuan tentang berkas yang tidak diperlihatkan kepada model dibuang |

**Pengaman.**

- Mengusulkan memerlukan `ai:propose`; menyetujui atau menolak memerlukan `ai:approve` dan seseorang (token API ditolak). Usulan diputuskan satu kali, di bawah kunci baris, dan ditolak bila subjeknya berubah sejak usulan dibuat (§2.3.2).
- Masukan dikumpulkan oleh agen, bukti dipotong hingga `RS_AI_MAX_EVIDENCE_CHARS` (6000) dan diredaksi (rahasia selalu, data pribadi bila `RS_AI_REDACT_PII` bernilai true), kredensial target proyek yang tersimpan disamarkan, dan konten target dipagari sebagai data dengan nonce (`api/app/ai/redaction.py`, `api/app/ai/prompts.py`).
- `GET /api/ai/preview` menampilkan prompt persis yang akan dikirim suatu usulan dan tujuannya, tanpa memanggil model atau menyimpan apa pun.
- `POST /api/ai/batch` membuat usulan untuk banyak temuan dalam satu proyek, paling banyak 50 per permintaan (`BATCH_MAX`; AI Console mengirim 25), masing-masing disimpan dan diputuskan secara terpisah.
- `GET /api/ai/oversight` (`audit:read`) mencantumkan, per usulan, siapa yang meminta, model mana yang menjawab dan apakah data keluar dari instalasi, apa yang disamarkan, serta siapa yang memutuskan apa dan kapan.
- Lapisan AI tidak memanggil kode apa pun yang mengirim lalu lintas ke target (§2.3.2).

**Sumber:** `api/app/ai/service.py`, `api/app/ai/agents/` (semua agen), `api/app/ai/providers/__init__.py`, `api/app/ai/providers/self_hosted.py`, `api/app/ai/providers/anthropic.py`, `api/app/ai/redaction.py`, `api/app/ai/prompts.py`, `api/app/routers/ai.py`, `api/app/config.py`, `api/app/entitlements.py` (`Feature.AI_MODELS`)

### 4.7 Pelaporan

```mermaid
sequenceDiagram
    autonumber
    actor U as Penulis laporan
    participant API as C-02 api
    participant DB as C-01 db
    participant N as Subproses Node dan Chromium
    U->>API: POST /api/projects/{id}/reports (kind, format, lang, target_ids)
    API->>API: fitur lisensi reports, watermark dari lisensi
    API->>DB: baca temuan, target, pemindaian, laporan sebelumnya
    API->>API: bangun set data bersumber tunggal dan render formatnya
    opt format pdf
        API->>N: html_to_pdf.cjs, JavaScript mati, luring, batas 90 detik
        N-->>API: byte PDF
    end
    API->>DB: baris reports dengan byte dan snapshot temuan, audit report.generate
    U->>API: GET /api/reports/{id}/download
    API-->>U: byte yang tersimpan
```

Diagram ini menunjukkan laporan yang dirender satu kali dari temuan yang tersimpan lalu disimpan, sehingga setiap unduhan sesudahnya mengembalikan byte tersimpan yang sama.

1. `POST /api/projects/{id}/reports` memerlukan `reports:generate` dan fitur lisensi `reports`. Body menyebutkan jenis, format, bahasa (`en` atau `id`), dan secara opsional `target_ids`; jika dihilangkan, kosong, atau menyebut semua target, artinya seluruh proyek.
2. Jenis laporan menentukan format yang diizinkan (`api/app/enums.py`, `REPORT_FORMATS`); kombinasi lain menghasilkan `400`:

   | Jenis | Format |
   |---|---|
   | `executive` | `pdf`, `docx`, `json` |
   | `technical` | `pdf`, `docx`, `sarif`, `json` |
   | `tracker` | `csv`, `xlsx`, `jira`, `json` |
   | `delta` | `pdf`, `docx`, `json` |
   | `closure` | `pdf`, `docx` |

3. `reporting/generate.py` membangun satu set data dari temuan yang tersimpan (`reporting/dataset.py`) dan merendernya: HTML untuk PDF (`reporting/html.py`), Word native (`reporting/docx_report.py`), JSON milik RiftScope dan SARIF 2.1.0 (`reporting/machine.py`), serta CSV, XLSX, dan JSON bulk-create Jira (`reporting/tracker.py`). Setiap format menjelaskan temuan yang sama.
4. PDF dihasilkan oleh `reporting/pdf.py`, yang menjalankan `node reporting/html_to_pdf.cjs` dengan Playwright yang mengendalikan Chromium (`RS_CHROMIUM_PATH`). Konteks browser menonaktifkan JavaScript dan berada dalam keadaan luring, dan setiap permintaan selain `data:` dan `about:blank` dibatalkan, sehingga perender tidak menjalankan skrip dan tidak mengambil apa pun. Font disematkan. Toolchain yang tidak ada atau perenderan yang melebihi 90 detik menghasilkan jawaban `503 PDF rendering unavailable`.
5. Bila lisensi tidak mencakup `reports.unwatermarked` (Community, dan setiap lisensi trial), PDF dan DOCX membawa watermark di setiap halaman: "RiftScope Community edition", atau "Trial license — not for distribution" untuk lisensi trial.
6. Laporan delta dibandingkan dengan laporan dasar: laporan yang diberikan, atau laporan sebelumnya yang terbaru yang mencakup semua target yang dipilih.
7. Laporan disimpan sebagai baris `reports` yang tidak dapat diubah: byte hasil render, snapshot status, tingkat keparahan, prioritas, dan judul setiap temuan, target yang dicakupnya, serta laporan dasarnya. Log audit mencatat `report.generate`.
8. Daftar laporan menandai setiap laporan terbaru sebagai mutakhir atau usang dengan membandingkan temuan saat ini dengan snapshot-nya (`reporting/freshness.py`). Unduhan (`GET /api/reports/{id}/download`, `reports:read`) mengembalikan byte yang tersimpan dan mengikuti pembatasan cakupan organisasi, sehingga client viewer hanya dapat membaca laporan organisasinya sendiri.

**Sumber:** `api/app/routers/reports.py` (`create_report`), `api/app/reporting/generate.py`, `api/app/reporting/dataset.py`, `api/app/reporting/html.py`, `api/app/reporting/pdf.py`, `api/app/reporting/html_to_pdf.cjs`, `api/app/reporting/docx_report.py`, `api/app/reporting/machine.py`, `api/app/reporting/tracker.py`, `api/app/reporting/freshness.py`, `api/app/enums.py`, `api/app/models.py` (`Report`)

### 4.8 Definisi dan pembaruan konten

Definisi (konten pemindaian) adalah data deteksi milik vendor: basis data CVE, templat Nuclei, aturan header keamanan, daftar probe, dan klasifikasi aturan APK. Definisi berubah tanpa memerlukan rilis RiftScope. Definisi tiba melalui tiga jalur yang berakhir pada pemeriksaan yang sama:

| Jalur | Pemicu | Unit yang dipasang | Kode |
|---|---|---|---|
| Bundel konten v1 (berkas) | Administrator mengimpor `.riftbundle` yang entri pertamanya `manifest.json` | Seluruh bundel, atau tidak sama sekali | `api/app/offline/bundle.py`, `api/app/offline/service.py` (`import_bundle_file`) |
| Bundel paket v2 (berkas) | Administrator mengimpor bundel yang entri pertamanya `index.json` | Setiap paket secara terpisah | `api/app/offline/package.py`, `api/app/offline/packages.py` (`import_file`) |
| Pemeriksaan daring | **Check for updates** (Periksa pembaruan), atau jadwal otomatis setelah administrator mengaktifkannya | Setiap paket secara terpisah | `api/app/offline/updates.py`, `api/app/offline/agent.py` |

```mermaid
sequenceDiagram
    autonumber
    actor A as Administrator
    participant API as C-02 api
    participant DB as C-01 db
    participant V as Volume konten
    A->>API: POST /api/system/bundles (berkas, atau unggahan yang telah selesai)
    API->>API: system:manage, fitur lisensi content.updates
    API->>API: entri arsip pertama menentukan v1 atau v2, belum ada yang dipercaya
    API->>API: hanya baca bagian kepala yang ditandatangani, verifikasi Ed25519 terhadap kunci tepercaya
    alt bundel v1
        API->>API: schema_version, versi yang benar-benar lebih baru, tanggal bertanda tangan dalam masa pembaruan
        API->>API: ekstrak hanya berkas yang tercantum, masing-masing ditahan pada ukuran dan SHA-256
        API->>V: siapkan dan tukar ke offline_data_dir/bundle_version
        API->>DB: bundel sebelumnya nonaktif, baris offline_bundles baru aktif, audit bundle.import
    else bundel v2
        API->>API: indeks menyebut lisensi instalasi ini
        API->>DB: kunci impor, terapkan pencabutan
        loop setiap paket
            API->>API: verifikasi paket, mesin, skema, hak penggunaan, downgrade, validasi
            API->>V: siapkan dan tukar ke packages/name/sequence
            API->>DB: ganti rilis aktif, audit definitions.install atau penolakan
        end
    end
```

Diagram ini menunjukkan berkas bundel yang diverifikasi sebelum apa pun dibongkar, lalu dipasang secara utuh (v1) atau paket demi paket (v2).

**Verifikasi berkas bundel.**

1. Entri arsip pertama menentukan verifikator; belum ada yang dipercaya (`package.bundle_format`).
2. Hanya bagian kepala yang ditandatangani yang dibaca lebih dulu: `manifest.json` (paling besar 1 MB) dan `manifest.sig` (paling besar 4 KB) untuk v1, `index.json` dan `index.sig` untuk v2. Keduanya harus menjadi dua entri pertama. Tanda tangan digital harus terverifikasi terhadap kunci vendor tepercaya (§4.9) sebelum apa pun ditulis ke disk.
3. Dokumen yang ditandatangani divalidasi: untuk v1, `schema_version` paling tinggi 1 (yang lebih baru ditolak dengan "upgrade RiftScope first"), versi, tanggal pembuatan, ID kunci, jumlah, dan paling banyak 10.000 entri konten berjenis `nvd_cve`, `nuclei_templates`, dan `cwe_owasp` dengan jalur yang aman dan unik, ukuran, serta hash SHA-256. Indeks v2 harus memiliki `format` `riftbundle/2`, ID lisensi, tanggal pembuatan, dan paling banyak 64 paket, masing-masing dengan versi `YYYY.MM.DD.N`, nomor urut (sequence), ukuran, dan hash, ditambah daftar pencabutan dari vendor.
4. Hanya berkas yang tercantum dalam dokumen yang ditandatangani yang diekstrak, masing-masing ditahan pada ukuran dan hash yang dideklarasikan; tautan, berkas khusus, dan entri yang tidak tercantum menyebabkan bundel ditolak.

**Pemasangan v1.** Bundel harus benar-benar lebih baru daripada bundel yang aktif (tidak ada impor ulang, tidak ada downgrade), lisensi harus mencakup `content.updates` (rute menolak lisensi tanpa fitur itu dengan `403` kode `feature`), dan `created_at` bundel yang ditandatangani tidak boleh lebih lambat daripada akhir masa pembaruan lisensi (`updates.until`, atau `expires_at` bila tidak ada; jika tidak, `403` dengan kode `entitlement`). Berkas yang tercantum disiapkan di samping `RS_OFFLINE_DATA_DIR/<bundle_version>/` lalu ditukar masuk, baris bundel sebelumnya ditandai nonaktif (berkasnya tetap di disk), dan baris baru menjadi aktif. Tidak ada cara untuk kembali ke bundel v1 sebelumnya. Konten bundel v1 yang `source`-nya menyebut rilis yang kemudian ditarik vendor tidak lagi digunakan (`service.active_content_path`).

**Pemasangan v2** (`packages.import_file`, `packages.apply`). Indeks harus menyebut ID lisensi yang terpasang; jika tidak, seluruh bundel ditolak. Di bawah advisory lock PostgreSQL (satu impor atau pemeriksaan pada satu waktu), daftar pencabutan diterapkan lebih dulu, lalu setiap paket diputuskan secara terpisah. Menurut urutan dalam kode (OI-RA-04), sebuah paket ditolak dengan suatu kode bila:

| Kode | Alasan |
|---|---|
| `unsupported` | Mesin ini tidak membaca paket tersebut (`remediation-kb`, `taxonomy`). Yang dibaca adalah `cve-db`, `nuclei-templates`, `web-rules`, `probe-lists`, `apk-rules` |
| `signature`, `hash` | Tanda tangan manifesnya sendiri tidak terverifikasi, paket itu bukan berkas yang tercantum dalam indeks, atau berkas-berkasnya tidak cocok |
| `revoked` | Vendor menarik rilis ini, saat ini atau dalam daftar yang pernah diterima sebelumnya |
| `engine` | `min_engine` lebih tinggi, atau `max_engine` lebih rendah, daripada versi mesin ini (§6.4) |
| `schema` | Definisinya bukan `defs.riftscope/v1` |
| `entitlement` | Dirilis setelah akhir masa pembaruan lisensi |
| `downgrade` | Rilis paket yang lebih baru dan tidak ditarik pernah dipasang sebelumnya |
| `validation` | Kontennya tidak dapat dibaca dengan cara mesin membacanya |

**Aktivasi.** Paket yang lolos dibaca dengan cara pemindaian akan membacanya (berkas CVE harus memuat record yang dapat digunakan; arsip Nuclei dibongkar saat itu juga, bukan saat pemindaian; berkas aturan diurai), ditempatkan di bawah `RS_OFFLINE_DATA_DIR/packages/<package>/<sequence>/` melalui direktori staging yang ditukar masuk secara utuh, dan baru setelah itu diaktifkan: baris rilis sebelumnya ditetapkan nonaktif dan yang baru aktif dalam transaksi yang sama. Indeks unik parsial (`uq_definition_package_active`) mengizinkan satu rilis aktif per paket. Empat rilis terbaru dari setiap paket tetap disimpan di disk (`KEEP_RELEASES`); rilis nonaktif yang lebih lama dihapus. Paket yang ditolak tidak mengubah apa pun.

**Rollback (pengembalian ke versi sebelumnya).** Bila daftar pencabutan yang ditandatangani (indeks v2 atau katalog) menarik suatu rilis, penarikan itu dicatat di `definition_revocations` meskipun rilis tersebut tidak pernah dipasang di sini. Jika rilis itu sedang digunakan, rilis terbaru yang masih ada di disk dan tidak ditarik menjadi aktif; jika tidak ada yang tersisa, mesin menggunakan apa yang sudah tertanam di dalam kode. Rilis yang berkasnya tidak dapat dibaca saat pemindaian juga tidak digunakan (`packages.layer`).

**Cara mesin menggunakannya.** Setiap eksekusi membaca rilis aktif dari setiap paket sebagai lapisan di bawah perubahan milik operator sendiri (Scan configuration). Scan configuration menampilkan sumber setiap set aturan. Feed CVE yang digunakan adalah paket `cve-db` atau `nvd_cve` dari bundel v1, mana pun yang bertanggal lebih baru (`scanning/cve_feed.py`, `active_path`). Templat Nuclei diambil dari `RS_NUCLEI_TEMPLATES_DIR`, lalu dari unggahan langsung, lalu dari set milik vendor (`scanning/nuclei.py`, `resolve_templates_dir`).

```mermaid
sequenceDiagram
    autonumber
    participant X as Permintaan admin atau tick eksekutor
    participant API as Proses RiftScope
    participant DB as C-01 db
    participant US as Update Server
    X->>API: Check for updates, atau pemeriksaan otomatis yang jatuh tempo dan sudah diklaim
    API->>DB: advisory lock sesi, jika tidak 409 sibuk
    alt belum ada token instans yang tersimpan
        API->>US: POST /v1/registrations (lisensi, ID instalasi, versi mesin)
        US-->>API: token instans, disimpan terenkripsi
    end
    API->>US: GET /v1/license (Bearer token)
    US-->>API: dokumen lisensi terbaru, dipasang bila lebih baru
    API->>US: GET /v1/catalog (Bearer token, X-RiftScope-Engine)
    US-->>API: katalog bertanda tangan
    API->>API: verifikasi tanda tangan, kecocokan lisensi dan instalasi, belum kedaluwarsa
    API->>DB: terapkan pencabutan
    loop setiap rilis baru
        API->>US: GET /v1/packages/name/sequence
        API->>API: tahan pada ukuran dan SHA-256 katalog, lalu pasang sebagai paket v2
    end
    API->>DB: catat hasil, audit definitions.check
    API->>US: POST /v1/status (nomor urut terpasang, ID set, kode penolakan, mode)
```

Diagram ini menunjukkan satu pemeriksaan daring: registrasi bila diperlukan, penyegaran lisensi, katalog bertanda tangan, unduhan rilis baru yang dipasang dengan pemeriksaan yang sama seperti bundel, dan laporan status akhir.

**Pemeriksaan daring** (`updates.check` di bawah `agent.check`):

1. Prasyarat: `RS_UPDATE_SERVER_URL` ditetapkan (alamat `https://` di luar lingkungan pengembangan), `RS_AIR_GAPPED` bernilai false, mode bukan `off`, dan lisensi mencakup `content.updates`. Jika tidak, `POST /api/system/definitions/check` menjawab `409` (belum disiapkan, mode `off`, atau pemeriksaan lain sedang berjalan), `403` (lisensi), atau `502` beserta alasannya bila server menolak atau tidak dapat dijangkau.
2. Hanya satu pemeriksaan yang berjalan per penerapan: setiap pemeriksaan memegang advisory lock PostgreSQL pada koneksinya sendiri sejak permintaan pertama hingga laporannya.
3. Server tidak dipercaya untuk apa pun. Katalog tiba sebagai dokumen `{payload, signature, key_id}` yang ditandatangani. Katalog harus terverifikasi terhadap kunci vendor tepercaya, memiliki `catalog_version` 1, menyebut lisensi dan instalasi ini, dan belum kedaluwarsa. Setiap paket membawa tanda tangannya sendiri, dan setiap unduhan ditahan pada ukuran dan hash yang tercantum dalam katalog, dalam 240 detik untuk pemeriksaan manual dan 30 menit untuk pemeriksaan otomatis. Lisensi yang dicabut menghentikan pemeriksaan; apa yang sudah terpasang tetap digunakan.
4. Yang dikirim RiftScope: dokumen lisensi (saat registrasi), ID instalasi dan tokennya, versi mesin, nomor urut paket yang terpasang dan ID set definisi, kode penolakan, serta apakah pemeriksaan bersifat manual atau otomatis. Tidak pernah target, host, pemindaian, temuan, atau pengguna.

**Mode pembaruan** (`agent.py`; `GET` dan `PUT /api/system/definitions/updates`, `system:manage`, diaudit sebagai `updates.settings`): `off` (hanya berkas bundel), `manual` (bawaan), dan `automatic` (ditambah pemeriksaan setiap `interval_hours`, 1 sampai 168, bawaan 6). Beralih ke `automatic` memerlukan `content.updates` (`403`) dan instalasi yang dapat menjangkau server (`409`). Instalasi yang air-gapped, atau yang tidak memiliki `RS_UPDATE_SERVER_URL`, berstatus `off` apa pun pilihannya. Tick jadwal eksekutor mengklaim pemeriksaan otomatis yang jatuh tempo (`FOR UPDATE SKIP LOCKED`, dengan menggeser `next_check_at` terlebih dahulu) dan menjalankannya di thread tersendiri, sehingga kill switch tetap menjangkau pemindaian yang sedang berjalan. Setelah berhasil, pemeriksaan berikutnya dilakukan satu interval kemudian, dengan selisih sekitar 10%. Setelah gagal, pemeriksaan mundur (back off) mulai dari 5 menit, berlipat dua hingga satu hari, dengan selisih sekitar 20%, dan tidak pernah lebih cepat daripada `Retry-After` dari server. Pemeriksaan otomatis tidak menyebut pengguna: entri auditnya tidak memiliki pelaku dan mencatat `trigger: automatic` serta `enabled_by`. Hasil terakhir disimpan di `definition_update_state` dan per paket di `definition_package_status`; pemeriksaan jatuh tempo yang tidak diambil selama 15 menit ditampilkan sebagai terlambat (overdue).

**Penanganan kegagalan.** Pembaruan yang gagal atau ditolak tidak mengubah apa pun yang sedang digunakan; pemindaian tetap memakai definisi yang dimilikinya. Bundel yang tidak terverifikasi ditolak secara utuh (`422` beserta alasannya).

**Sumber:** `api/app/offline/bundle.py`, `api/app/offline/package.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py`, `api/app/offline/updates.py`, `api/app/offline/agent.py`, `api/app/offline/service.py`, `api/app/offline/online.py`, `api/app/routers/offline.py` (`import_bundle`, `_import_any`), `api/app/scanning/cve_feed.py`, `api/app/scanning/nuclei.py`, `api/app/models.py` (`OfflineBundle`, `DefinitionPackage`, `DefinitionRevocation`, `DefinitionUpdateState`, `DefinitionPackageStatus`), `deploy/README.md` §6

### 4.9 Lisensi dan aktivasi

Lisensi adalah dokumen yang ditandatangani vendor dan diverifikasi secara luring terhadap kunci vendor tepercaya. RiftScope tidak pernah menandatangani apa pun; RiftScope hanya memverifikasi. Format pada tingkat field ada di §6.3 (IF-37 sampai IF-40) dan US-TSD §6.

**Kunci tepercaya** (`api/app/offline/trust.py`, `trusted`), sesuai urutan:

1. Setiap `*.pem` di bawah `api/vendor-keys/` (paling banyak delapan). Bila ada satu saja, kunci-kunci inilah satu-satunya akar kepercayaan di lingkungan apa pun; konfigurasi tidak dapat menambah atau menggantinya. Pada commit `814d332`, direktori ini hanya berisi `README.md`.
2. Jika tidak ada, kunci di `RS_VENDOR_PUBLIC_KEY` (satu atau beberapa blok PEM, paling banyak delapan; kunci pengembangan tidak pernah diambil dari sini di luar lingkungan pengembangan).
3. Kunci pengembangan (bagian privatnya ada di `deploy/dev-keys/`), hanya pada `RS_ENV` pengembangan dan hanya bila `RS_TRUST_DEV_VENDOR_KEY=true` atau kunci itu dikonfigurasi, dan tidak pernah berdampingan dengan kunci bawaan.

API menolak untuk berjalan bila `RS_VENDOR_PUBLIC_KEY` ditetapkan tetapi tidak memuat kunci Ed25519, dan, di luar lingkungan pengembangan, bila `RS_TRUST_DEV_VENDOR_KEY=true` atau kunci yang dikonfigurasi adalah kunci pengembangan (`trust.problem`). Tanpa kunci tepercaya, tidak ada yang dapat diverifikasi: tidak ada lisensi yang terpasang, tidak ada bundel yang terimpor, dan instalasi berjalan sebagai Community. Sebuah dokumen dicoba terhadap setiap kunci tepercaya, dimulai dari kunci yang disebut oleh `key_id`-nya.

**Memasang lisensi** (`POST /api/system/license`, `system:manage`; tepat salah satu dari `file`, paling besar 64 KB, atau `key`, paling panjang 8.192 karakter):

1. Kunci (`RSK1-…`) didekode kembali menjadi dokumen yang ditandatangani (§6.3, IF-38); kunci yang salah ketik gagal dalam pemeriksaan CRC-32 sebelum tanda tangan apa pun dicoba.
2. Pembungkus `{payload, signature, key_id}` diurai dan tanda tangan Ed25519 diverifikasi atas string `payload` yang persis (`offline/license.py`, `verify`). Field payload yang tidak dikenal diabaikan.
3. Lisensi yang terikat pada instalasi lain (`instance` tidak sama dengan ID `rsi_…` instalasi ini) tidak valid di sini.
4. Kedaluwarsa dinilai terhadap tanggal yang lebih akhir antara tanggal hari ini dan tanggal tertinggi yang pernah dilihat instalasi ini (`system_state.clock_high_water`, ditulis dalam transaksinya sendiri oleh `service.observe_date`), sehingga memundurkan jam tidak menghidupkan kembali lisensi.
5. Hanya lisensi yang saat ini `valid` yang dapat dipasang (bukan yang dalam masa tenggang atau kedaluwarsa), dan bukan yang diterbitkan sebelum lisensi yang terpasang. Dokumen mentahnya disimpan dalam baris `license_records` yang baru; baris terbaru yang berlaku. Audit: `license.install` dengan `via` (`file` atau `key`).

**Status dan hak penggunaan** (`api/app/entitlements.py`, `current`). Dokumen yang terpasang diverifikasi ulang setiap kali hak penggunaan dibaca.

| Status lisensi | Edisi yang berlaku |
|---|---|
| Tidak ada yang terpasang | Community |
| `valid` | Edisi lisensi tersebut |
| `grace` (hingga `grace_days`, bawaan 14, setelah `expires_at`) | Edisi lisensi tersebut, dengan peringatan |
| `expired` (melewati masa tenggang), atau `invalid` (tanda tangan buruk, format rusak, terikat di tempat lain) | Community |
| Aktivasi `overdue` | Community, status `unactivated` |

Edisi menentukan fitur dan batas (`EDITION_FEATURES`, `EDITION_LIMITS`; matriksnya ada di `docs/licensing.md` §2–§3). Masa berlaku (term) `trial` menghapus `reports.unwatermarked`. Lisensi yang diterbitkan sebelum adanya edisi (tanpa field `edition`) tetap mempertahankan makna lamanya: `modules`-nya menentukan fitur dan `target_cap` menentukan batas target aktif. Penegakan:

- Rute yang memulai pekerjaan berbatas lisensi mendeklarasikan fiturnya (`require_feature`); rute yang fiturnya bergantung pada body memeriksa di handler (`HANDLER_GATED`); rute pengubah status yang tidak pernah dibatasi dicantumkan (`ALWAYS_ON`: pekerjaan inti, kontrol keselamatan, proses masuk, penghapusan, konfigurasi). `tests/test_entitlements.py::test_every_route_that_changes_state_has_a_license_decision` gagal bila ada rute pengubah status yang tidak termasuk dalam satu pun dari ketiganya.
- Batas hanya diperiksa di tempat kapasitas ditambahkan (`assert_limit`): seat (pengguna Admin, Lead, dan Tester yang aktif), target aktif (target dalam proyek yang belum ditutup), organisasi; pemindaian serentak membatasi dispatcher (§4.3). Instalasi yang melampaui batas tetap mempertahankan semua yang dimilikinya.
- Pekerjaan yang dimulai belakangan diperiksa lagi saat dimulai: persetujuan, dispatch, pemicuan jadwal, uji ulang, dan uji login.
- Penolakan berupa `403` dengan `detail` yang dapat dibaca mesin: `{"code": "feature", "feature", "edition", "message"}`, `{"code": "limit", "limit", "max", "used", "message"}`, atau `{"code": "entitlement", "message"}` (`main.py` memetakan `LicenseBlock`).
- `GET /api/system/entitlements` mengembalikan edisi, masa berlaku, status, fitur, batas beserta pemakaiannya, watermark, dan tanggal kepada setiap pengguna staf (tidak kepada client viewer).

**Aktivasi.** Lisensi dengan `"activation": "required"` dan tanpa `instance` berfungsi selama 30 hari (`ACTIVATION_GRACE_DAYS`) sejak hari ID lisensinya pertama kali dipasang di instalasi ini, dinilai berdasarkan tanggal high-water jam, sehingga memasang ulang maupun memundurkan jam tidak memulai ulang jendela tersebut. Setelah itu, instalasi berjalan sebagai Community sampai lisensi diikat. Lisensi yang sudah menyebut instalasi ini tidak memerlukan aktivasi. Status aktivasi (`service.activation`): `none`, `not_required`, `pending`, `overdue`, atau `activated`.

```mermaid
sequenceDiagram
    autonumber
    actor A as Administrator
    participant API as C-02 api
    participant DB as C-01 db
    actor V as Staf vendor
    participant US as Konsol Update Server
    A->>API: GET /api/system/license/activation
    API-->>A: status pending, sisa hari, permintaan RSR1
    A->>V: kirim permintaan melalui saluran apa pun
    V->>US: aktivasi luring dengan permintaan tersebut
    US-->>V: kunci aktivasi, lisensi yang ditandatangani ulang dengan instance terisi
    V->>A: kunci aktivasi RSK1, atau berkas lisensi
    A->>API: POST /api/system/license (key)
    API->>API: verifikasi tanda tangan, instance sama dengan instalasi ini
    API->>DB: baris license_records baru, status activated, audit license.install
```

Diagram ini menunjukkan aktivasi luring: permintaan instalasi dikirim ke vendor melalui saluran apa pun, dan kunci aktivasi dari vendor dipasang seperti lisensi lainnya.

**Aktivasi luring.** `GET /api/system/license/activation` (`system:manage`) mengembalikan status, sisa hari, ID instalasi, ID lisensi, ketersediaan aktivasi daring, dan, bila statusnya `pending` atau `overdue`, teks permintaan `RSR1-…`. Permintaan tersebut memuat ID lisensi, ID instalasi, organisasi, versi mesin, dan tanggal; permintaan ini tidak ditandatangani dan hanya dilindungi oleh CRC-32 terhadap salah ketik (`offline/licensekey.py`, `encode_request`). Vendor menjawab dengan kunci aktivasi: lisensi yang sama yang ditandatangani ulang dengan `instance` diisi instalasi ini. Kunci ini dipasang melalui `POST /api/system/license` dan ditolak di instalasi lain mana pun.

```mermaid
sequenceDiagram
    autonumber
    actor A as Administrator
    participant API as C-02 api
    participant DB as C-01 db
    participant US as Update Server
    A->>API: POST /api/system/license/activate-online
    API->>API: RS_UPDATE_SERVER_URL ditetapkan dan tidak air-gapped, jika tidak 409
    API->>US: POST /v1/registrations (lisensi, ID instalasi, versi mesin)
    US-->>API: 201 dengan token instans
    API->>DB: token terenkripsi di system_state, langsung di-commit
    API->>US: GET /v1/license (Bearer token)
    US-->>API: lisensi yang terikat pada instalasi ini
    API->>API: verifikasi secara lokal seperti lisensi lainnya
    API->>DB: baris license_records, audit license.activate_online
```

Diagram ini menunjukkan aktivasi daring: satu registrasi dan satu permintaan lisensi, setelah itu dokumen yang dikembalikan diverifikasi dan dipasang secara lokal.

**Aktivasi daring** (`offline/online.py`, `activate`). Hanya tersedia bila `RS_UPDATE_SERVER_URL` ditetapkan dan `RS_AIR_GAPPED` bernilai false, dan hanya ketika administrator menekan tombolnya. Klien HTTP tidak mengikuti pengalihan dan menunggu paling lama 20 detik per permintaan. Registrasi mengambil salah satu seat `max_instances` milik lisensi di server; token instansnya disimpan terenkripsi (§5.4) dan langsung di-commit. Jika server mengembalikan dokumen yang sudah terpasang, tidak ada lagi yang dipasang. Penolakan diterjemahkan menjadi kalimat biasa (`registration_limit`, `registration_exists`, `instance_revoked`, `instance_mismatch`, `revoked`, `license_unknown`, `license_invalid`) dan dijawab dengan `502`. **Check for updates** menggunakan registrasi dan token yang sama dan meminta lisensi lagi sebelum katalog, sehingga perpanjangan lisensi tiba tanpa berkas (§4.8).

**Sumber:** `api/app/offline/trust.py`, `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/service.py` (`install_license`, `observe_date`, `installation_id`, `activation`, `activation_request`), `api/app/offline/online.py`, `api/app/entitlements.py`, `api/app/routers/offline.py`, `api/app/main.py`, `api/vendor-keys/README.md`, `docs/licensing.md`

### 4.10 Notifikasi dan pelacak isu

```mermaid
sequenceDiagram
    autonumber
    participant S as Eksekutor pemindaian atau API
    participant DB as C-01 db
    participant N as Pengirim notifikasi di C-02
    participant H as Penerima webhook atau relay SMTP
    S->>DB: peristiwa: satu baris notification_deliveries per kanal yang berlangganan
    S->>N: bangunkan setelah commit
    N->>DB: pengiriman yang jatuh tempo
    N->>N: webhook: penjaga SSRF, tanda tangan HMAC bila secret ditetapkan
    N->>H: POST JSON, atau kirim e-mail
    alt terkirim
        N->>DB: status delivered
    else gagal
        N->>DB: percobaan ditambah satu, percobaan berikutnya setelah jeda yang makin panjang
    end
```

Diagram ini menunjukkan outbox notifikasi: peristiwa ditulis sebagai baris pengiriman dalam transaksi yang sama dengan perubahannya, dan pengirim latar mengirimkannya dengan percobaan ulang.

**Kanal** (`POST`, `PATCH`, `DELETE /api/notifications/channels`, `system:manage`; membuat, mengubah, dan menguji memerlukan fitur lisensi `notifications`). Kanal berupa URL webhook atau daftar penerima e-mail, beserta peristiwa yang diinginkannya:

| Peristiwa | Kapan |
|---|---|
| `scan.finished` | Pemindaian berakhir: completed, failed, killed, atau cancelled |
| `scan.awaiting_approval` | Rencana pemindaian sedang menunggu persetujuan |
| `finding.reopened` | Temuan yang ditutup sebagai diperbaiki teramati lagi |
| `risk_acceptance.expiring` | Penerimaan risiko akan berakhir dalam 7 hari |
| `risk_acceptance.expired` | Penerimaan risiko telah berakhir dan temuan terbuka kembali |

**Pengiriman** (`api/app/notify.py`):

1. `emit` menulis satu baris `notification_deliveries` per kanal aktif yang berlangganan peristiwa tersebut, dalam transaksi pemanggil, dan membangunkan pengirim setelah commit.
2. Thread pengirim berjalan di C-02 bila `RS_BACKGROUND_JOBS` bernilai true (bawaan); tetapkan false pada replika API tambahan agar thread ini hanya berjalan di satu tempat.
3. Pengiriman dicoba hingga 5 kali, dengan jeda 30 detik, 2 menit, 10 menit, dan 30 menit; galat permanen (misalnya secret yang tidak dapat didekripsi) menghentikan percobaan ulang. Hasilnya disimpan untuk log pengiriman (`GET /api/notifications/deliveries`).
4. **Webhook:** `POST` JSON, ditandatangani dengan `X-RiftScope-Signature: sha256=<HMAC-SHA256 of the body>` bila kanal memiliki secret. URL melewati penjaga SSRF (`api/app/outbound.py`): hanya `https` kecuali `RS_NOTIFY_ALLOW_HTTP=true`; tanpa kredensial di URL; setiap alamat hasil resolve harus publik kecuali `RS_NOTIFY_ALLOW_PRIVATE=true`; koneksi menuju alamat yang telah diperiksa; pengalihan tidak diikuti; batas waktu `RS_NOTIFY_TIMEOUT_SECONDS` (10).
5. **E-mail:** teks biasa melalui `RS_SMTP_HOST` pada `RS_SMTP_PORT` (587), dengan STARTTLS bila `RS_SMTP_STARTTLS` bernilai true, TLS implisit pada port 465, login bila `RS_SMTP_USER` ditetapkan, dengan pengirim `RS_SMTP_FROM`. Tanpa host, kanal e-mail melaporkan "not configured".
6. Payload memuat ID, judul, jumlah, dan tautan yang dibangun dari `RS_PUBLIC_URL`, tidak pernah bukti, kredensial, atau nilai cookie; `_scrub` membuang setiap kunci yang tampak seperti salah satunya.

**Pelacak isu** (`api/app/trackers/`). Satu proyek memiliki paling banyak satu koneksi (`PUT /api/projects/{id}/tracker`, `projects:manage`, fitur lisensi `trackers`):

- **Jira** (REST API v2): URL dasar diberikan administrator dan melewati penjaga SSRF; autentikasinya Basic `email:api_token` bila e-mail dikonfigurasi, selain itu `Bearer` (personal access token Data Center).
- **GitHub Issues**: selalu `https://api.github.com`, token `Bearer`.
- Token dienkripsi saat disimpan (§5.4) dan tidak pernah dikembalikan.
- Pengajuan (`POST /api/findings/{id}/issue`, `findings:triage`, lisensi `trackers`) mengirim judul, tingkat keparahan, deskripsi, ringkasan remediasi, dan tautan balik temuan; bukti mentah hanya disertakan bila orang yang mengajukan memintanya.
- Sinkronisasi berjalan setiap jam dalam sweep dan atas permintaan (`POST …/issue/sync`, `POST /api/projects/{id}/tracker/sync`). Isu yang ditutup di pelacak (kategori status Jira `done`, status GitHub `closed`) memindahkan temuan yang sedang dalam remediasi ke `fix_claimed`, tidak pernah ke `closed`; uji ulanglah yang menutup temuan. Temuan yang ditutup di RiftScope mendapat komentar "closed" pada isunya (pekerjaan per menit, best effort).
- Kedua klien belum pernah diuji terhadap layanan yang sebenarnya (OI-15).

**Sweep berkala** (`api/app/sweeps.py`, C-02 dengan `RS_BACKGROUND_JOBS`): setiap jam, penerimaan risiko yang telah berakhir kembali ke `open` (dengan notifikasi akan berakhir dan telah berakhir), temuan dari aturan positif palsu yang telah berakhir kembali ke `open`, dan tautan pelacak disinkronkan; setiap menit, komentar penutupan dikirim dan eksekutor yang hilang dibereskan (reap).

**Sumber:** `api/app/notify.py` (`EVENTS`, `MAX_ATTEMPTS`, `BACKOFF_SECONDS`, `sign`, `send_email`), `api/app/outbound.py`, `api/app/routers/notifications.py`, `api/app/trackers/service.py`, `api/app/trackers/jira.py`, `api/app/trackers/github.py`, `api/app/routers/trackers.py`, `api/app/sweeps.py`, `api/app/risk_acceptance.py`, `api/app/config.py`

## 5. Desain data

### 5.1 Model data

Semua status persisten berada di PostgreSQL, dipetakan dengan SQLAlchemy 2 di `api/app/models.py`: 37 kelas yang dipetakan, masing-masing satu tabel. Setiap tabel yang dibuat oleh migrasi memiliki kelas yang dipetakan. Primary key berupa UUID kecuali disebutkan lain. Sebagian besar tabel memiliki `created_at` dan `updated_at` (`TimestampMixin`).

| Entitas (tabel) | Tujuan | Hubungan dan batasan utama |
|---|---|---|
| **Identitas** | | |
| `Organization` (`organizations`) | Organisasi klien; proyek dan client viewer dimiliki oleh satu organisasi | Dirujuk oleh `projects`, `users` (keduanya `RESTRICT`), dan `suppression_rules` (`CASCADE`) |
| `User` (`users`) | Akun: e-mail, peran, penanda aktif, pengikatan organisasi, hash Argon2 (null untuk akun khusus SSO), penghitung gagal masuk dan penguncian, issuer dan subject OIDC, `session_version` | `organization_id` ke `organizations`; unik (`oidc_issuer`, `oidc_subject`) |
| `ApiToken` (`api_tokens`) | Token API pribadi: hash SHA-256, prefiks tampilan, penanda baca-saja, masa berlaku, pencabutan, penggunaan terakhir | `user_id` ke `users`, `ON DELETE CASCADE` |
| **Otorisasi penugasan (engagement)** | | |
| `Document` (`documents`) | Bukti yang diunggah (RoE, surat otorisasi): byte, tipe, ukuran, SHA-256; tidak dapat diubah setelah ditulis | Dirujuk oleh `projects.roe_document_id` dan `targets.letter_document_id` |
| `Project` (`projects`) | Asesmen di bawah RoE: status, tingkat kekritisan, jendela otorisasi, otorisasi alamat privat dan metadata, dokumen RoE dan penanda tangannya, izin destruktif, penanggung jawab | `organization_id` (`RESTRICT`); CHECK `ck_project_window_order`, `ck_project_active_has_roe`, `ck_project_destructive_requires_roe` |
| `Target` (`targets`) | Aplikasi web, API, host, atau aplikasi seluler: URL dasar, hostname, status, verifikasi kepemilikan, surat, tumpukan teknologi, kredensial (jenis, konfigurasi non-rahasia, secret terenkripsi), pengaturan pemindaian per target | `project_id` (`RESTRICT`); unik (`project_id`, `base_url`); CHECK `ck_target_ready_verified`, `ck_target_verified_evidence` |
| `VerificationAttempt` (`verification_attempts`) | Catatan hanya-tambah atas setiap pemeriksaan kepemilikan, pengajuan, persetujuan, dan pencabutan | `target_id` (`RESTRICT`) |
| **Pemindaian** | | |
| `Scan` (`scans`) | Satu eksekusi mesin terhadap satu target: status, profil, intensitas, rencana (beserta fingerprint-nya), persetujuan, penghitung, ID temuan, alasan parsial, `stop_requested`, `claimed_by`, linimasa, ringkasan perubahan | `project_id`, `target_id` (`RESTRICT`); `schedule_id` (`SET NULL`) |
| `ScanRequest` (`scan_requests`) | Setiap permintaan yang dikirim pemindaian atau ditolak kebijakan egress, secara berurutan, dengan status, alasan, dan waktu | Primary key identitas big-integer; `scan_id` (`CASCADE`); unik (`scan_id`, `seq`) |
| `ScanLiveProgress` (`scan_live_progress`) | Apa yang sedang dilakukan pemindaian yang berjalan, sebagaimana terakhir dipublikasikan eksekutornya | Primary key `scan_id` (`CASCADE`); dihapus saat pemindaian berakhir |
| `ScanExecutor` (`scan_executors`) | Heartbeat setiap proses yang mengeksekusi pemindaian | Primary key `owner` |
| `ScanSchedule` (`scan_schedules`) | Pemindaian berulang atas satu target, beserta persetujuan tetapnya dan dasar yang disetujui | `project_id`, `target_id` (`CASCADE`) |
| `ScanPreset` (`scan_presets`) | Resep pemindaian bernama yang dapat digunakan ulang untuk dialog Run-scan | Pengguna sebagai pembuat dan penyunting |
| `ScanSettingsRow` (`scan_settings`) | Baris tunggal: pengaturan mesin yang diubah administrator, termasuk penimpaan aturan APK | Primary key integer 1; kunci yang tidak ada kembali ke nilai bawaan |
| `ScanWordlistEntry` (`scan_wordlist_entries`) | Entri daftar probe milik operator, yang ditambahkan atau yang menonaktifkan entri bawaan | Unik (`category`, `value`) |
| `SecurityHeaderRule` (`security_header_rules`) | Aturan header keamanan milik operator, yang menimpa atau menambah aturan dasar | Unik `header` |
| `ScanConfigVersion` (`scan_config_versions`) | Seluruh konfigurasi pemindaian setelah satu perubahan (dokumen ekspor), siapa yang mengubahnya, dan bagaimana | Primary key identitas big-integer; `actor_id` (`SET NULL`) |
| `SystemState` (`system_state`) | Baris tunggal: kill switch, tanggal high-water jam lisensi, ID instalasi (`rsi_…`), token instans Update Server yang terenkripsi | Primary key integer 1 |
| **Temuan** | | |
| `Finding` (`findings`) | Temuan yang dinormalisasi dan dideduplikasi: klasifikasi, CVSS 3.1 dan 4.0, bukti (diredaksi), status, triase, prioritas, penanggung jawab, remediasi, uji ulang, penerimaan risiko, pemetaan kepatuhan | `project_id`, `target_id` (`RESTRICT`); unik (`target_id`, `fingerprint`); `catalog_function_id`, `assignee_id`, `suppressed_by_rule_id` (`SET NULL`) |
| `SuppressionRule` (`suppression_rules`) | Memori positif palsu untuk satu target, satu proyek, atau seluruh organisasi | `organization_id`, `project_id`, `target_id` (`CASCADE`); CHECK pada `scope` |
| `ResolutionGuide` (`resolution_guides`) | Entri pustaka remediasi, CWE per tumpukan teknologi | Unik (`cwe`, `stack`) |
| `TrackerConnection` (`tracker_connections`) | Koneksi Jira atau GitHub milik proyek; tokennya terenkripsi | `project_id` (`CASCADE`), unik |
| `FindingIssueLink` (`finding_issue_links`) | Isu eksternal yang diajukan untuk suatu temuan dan status terakhir yang diketahui | `finding_id`, `project_id` (`CASCADE`); unik `finding_id` |
| **Spesifikasi Focus** | | |
| `SpecDocument` (`spec_documents`) | Spesifikasi yang diunggah (byte, format, hash) dan siapa yang menyetujui katalognya | `project_id`, `target_id` (`RESTRICT`) |
| `CatalogFunction` (`catalog_functions`) | Satu fungsi yang diurai dari spesifikasi, `pending`, `approved`, atau `excluded` | `spec_document_id` (`CASCADE`); unik (`spec_document_id`, `method`, `path`) |
| **Aplikasi seluler** | | |
| `ApkAnalysis` (`apk_analyses`) | Satu analisis atas APK yang diunggah: hash berkas, paket dan versi, laporan, kelengkapan per pemeriksaan, penghitung temuan, status dan tahap pekerjaan analisis mendalam, endpoint, cuplikan kode. APK itu sendiri tidak disimpan | `project_id`, `target_id` (`RESTRICT`) |
| **Pelaporan dan AI** | | |
| `Report` (`reports`) | Laporan yang dihasilkan: byte hasil render dan snapshot status temuan; tidak dapat diubah | `project_id` (`RESTRICT`); `base_report_id` (`SET NULL`) |
| `AiProposal` (`ai_proposals`) | Saran AI yang hanya berupa usulan: agen, subjek, perubahan yang diusulkan, alasan, mode dan model, jumlah redaksi, keputusan | `project_id`; pengguna sebagai pembuat dan peninjau |
| **Lisensi dan definisi** | | |
| `LicenseRecord` (`license_records`) | Setiap lisensi yang terpasang dan terverifikasi beserta dokumen mentahnya; yang terbaru yang berlaku | Pengguna sebagai pemasang |
| `OfflineBundle` (`offline_bundles`) | Setiap bundel konten v1 yang diimpor; satu yang aktif | Pengguna sebagai pengimpor |
| `DefinitionPackage` (`definition_packages`) | Setiap rilis paket definisi yang terpasang, beserta status pencabutannya | Unik (`package`, `sequence`); indeks unik parsial `uq_definition_package_active` (satu yang aktif per paket) |
| `DefinitionRevocation` (`definition_revocations`) | Setiap rilis yang ditarik vendor, baik terpasang di sini maupun tidak | Unik (`package`, `sequence`) |
| `DefinitionUpdateState` (`definition_update_state`) | Baris tunggal: mode pembaruan, interval, pemeriksaan berikutnya, back-off, pemeriksaan terakhir | Primary key integer; CHECK `id = 1`; CHECK pada `mode` |
| `DefinitionPackageStatus` (`definition_package_status`) | Per paket: pemeriksaan terakhir, keberhasilan terakhir, penolakan terakhir, tawaran terakhir | Primary key `package` |
| **Notifikasi dan audit** | | |
| `NotificationChannel` (`notification_channels`) | Kanal webhook atau e-mail beserta peristiwanya; secret webhook dienkripsi | Pengguna sebagai pembuat |
| `NotificationDelivery` (`notification_deliveries`) | Satu notifikasi untuk satu kanal dan hasil pengirimannya (outbox) | `channel_id` (`CASCADE`); indeks pada (`status`, `next_attempt_at`) |
| `AuditLog` (`audit_log`) | Catatan hanya-tambah dan berantai hash atas tindakan yang memerlukan hak istimewa | Primary key identitas big-integer; tanpa foreign key (pelaku disimpan berdasarkan ID dan e-mail); trigger basis data menolak `UPDATE`, `DELETE`, dan `TRUNCATE` |

```mermaid
erDiagram
    organizations ||--o{ projects : memiliki
    organizations |o--o{ users : "mengikat client viewer"
    users ||--o{ api_tokens : memiliki
    projects ||--o{ targets : memuat
    documents |o--o{ projects : "RoE untuk"
    documents |o--o{ targets : "surat untuk"
    targets ||--o{ verification_attempts : mencatat
    projects ||--o{ scans : memiliki
    targets ||--o{ scans : "dipindai oleh"
    scans ||--o{ scan_requests : mengirim
    scan_schedules |o--o{ scans : memicu
    targets ||--o{ scan_schedules : "dijadwalkan oleh"
    targets ||--o{ findings : memiliki
    scans |o--o{ findings : "pertama dan terakhir terlihat"
    findings ||--o| finding_issue_links : "diajukan sebagai"
    targets ||--o{ spec_documents : "dijelaskan oleh"
    spec_documents ||--o{ catalog_functions : menghasilkan
    catalog_functions |o--o{ findings : membatasi
    targets ||--o{ apk_analyses : "build dari"
    projects ||--o{ reports : "dilaporkan dalam"
    projects |o--o{ ai_proposals : "subjek dari"
```

Diagram ini menunjukkan entitas inti: organisasi memiliki proyek, proyek memuat target, dan pemindaian, temuan, spesifikasi, analisis APK, laporan, serta usulan AI bergantung pada target dan proyek.

**Sumber:** `api/app/models.py` (semua kelas), `api/app/db.py` (`Base`, `TimestampMixin`), `api/alembic/versions/`

### 5.2 Siklus hidup dan retensi data

RiftScope menyimpan data penugasan sampai seseorang menghapusnya; tidak ada pembersihan catatan bisnis berbasis waktu (OI-07). Aturan yang ditemukan dalam kode:

| Data | Aturan | Mekanisme |
|---|---|---|
| Proyek dan semua yang ada di bawahnya | Hanya dihapus oleh Admin (`projects:delete`), hanya oleh seseorang, dan ditolak selama ada pemindaian yang approved, queued, atau running, atau pekerjaan APK yang queued atau running. Yang dihapus, secara berurutan: upaya verifikasi, tautan isu, temuan, pemindaian, jadwal, fungsi katalog, spesifikasi, analisis APK, laporan, usulan AI, tautan pelacak, target, proyek, dan dokumen yang diunggah untuknya. Log audit tetap menyimpan catatan proyek dan entri `project.delete` beserta jumlahnya | `api/app/routers/projects.py` (`delete_project`) |
| Target | Dihapus beserta pemindaian, jadwal, temuan, spesifikasi, analisis APK, dan riwayat verifikasinya, serta beserta suratnya bila tidak ada target lain yang menggunakannya (`targets:manage`); ditolak selama ada pemindaian yang sedang berlangsung dan bila proyeknya ditutup | `api/app/routers/targets.py` (`delete_target`) |
| Pengguna | Hanya dihapus bila tidak ada catatan kerja yang merujuknya: foreign key menolak penghapusan, dan akun sebaiknya dinonaktifkan saja. Token dihapus bersama penggunanya (`CASCADE`); temuan yang ditugaskan kepadanya menjadi tidak ditugaskan (`SET NULL`). Admin aktif terakhir tidak dapat dihapus | `api/app/routers/users.py` (`delete_user`) |
| Log audit | Tidak pernah diperbarui atau dihapus; trigger menolak `UPDATE`, `DELETE`, dan `TRUNCATE`; baris tetap ada setelah objek yang dijelaskannya dihapus | `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `api/app/audit.py` |
| Proyek yang ditutup | Disimpan dalam keadaan baca-saja; proyek yang ditutup tidak dapat dibuka kembali, dan targetnya tidak lagi dihitung sebagai target aktif | `api/app/routers/projects.py`, `api/app/entitlements.py` (`usage`) |
| Log permintaan pemindaian, pengiriman notifikasi, laporan, dokumen, usulan AI, catatan lisensi | Disimpan sampai induknya dihapus (`CASCADE` dari pemindaian atau kanal, atau penghapusan proyek); catatan lisensi tidak pernah dihapus; tanpa batas umur | `api/app/models.py` |
| Progres langsung pemindaian | Dihapus saat pemindaian berakhir atau ditutup | `api/app/scanning/runner.py`, `api/app/scanning/monitor.py` |
| Heartbeat eksekutor | Baris yang diam selama 7 hari dihapus | `api/app/scanning/monitor.py` (`_FORGET_AFTER`) |
| Riwayat konfigurasi pemindaian | 200 versi terbaru disimpan | `api/app/scan_config_history.py` (`KEEP_VERSIONS`) |
| Penerimaan risiko dan aturan positif palsu | Risiko yang diterima kembali ke `open` setelah tanggalnya lewat, dan temuan suatu aturan kembali ke `open` setelah aturan itu berakhir (sweep per jam, sehingga dapat terlambat hingga satu jam) | `api/app/sweeps.py`, `api/app/risk_acceptance.py`, `api/app/suppressions.py` |
| Rilis paket definisi | Empat rilis terbaru dari setiap paket tetap disimpan di disk; rilis nonaktif yang lebih lama dihapus. Baris dan pencabutan tetap disimpan | `api/app/offline/packages.py` (`_prune`) |
| Bundel v1 | Baris dan direktori setiap bundel yang diimpor tetap disimpan; hanya satu yang aktif | `api/app/offline/service.py` (`import_bundle_file`) |
| Unggahan per bagian | Dihapus ketika permintaan yang menggunakannya mengklaimnya; unggahan yang belum selesai dihapus setelah satu jam tanpa bagian baru; seorang pengguna memiliki paling banyak tiga unggahan terbuka, dan memulai unggahan lain akan membuang yang tertua | `api/app/staging.py` (`MAX_IDLE_SECONDS`, `MAX_OPEN_PER_USER`) |
| Berkas APK yang diunggah | Disimpan di bawah `apk-jobs/` hanya sampai pekerjaan analisis mendalam selesai, gagal, atau dihentikan; berkas yatim yang berumur lebih dari enam jam dihapus saat eksekutor mulai berjalan. Hanya SHA-256 dan hasilnya yang disimpan | `api/app/apk/pipeline.py` |
| Pemindaian MobSF | Dihapus dari MobSF setelah laporannya dibaca, kecuali `RS_MOBSF_KEEP_SCANS=true` | `api/app/apk/mobsf.py` |
| Direktori kerja Nuclei, ZAP, dan dekompiler | Dihapus saat eksekusi berakhir; direktori milik proses yang sudah tidak ada dihapus saat eksekutor mulai berjalan (direktori ZAP dapat memuat header sesi) | `api/app/workdirs.py` |

**Sumber:** `api/app/routers/projects.py`, `api/app/routers/targets.py`, `api/app/routers/users.py`, `api/app/models.py`, `api/app/audit.py`, `api/app/scanning/monitor.py`, `api/app/scan_config_history.py`, `api/app/sweeps.py`, `api/app/offline/packages.py`, `api/app/offline/service.py`, `api/app/staging.py`, `api/app/apk/pipeline.py`, `api/app/apk/mobsf.py`, `api/app/workdirs.py`

### 5.3 Migrasi skema

- **Perangkat.** Alembic (`api/alembic.ini`, `script_location = alembic`). `api/alembic/env.py` mengimpor `app.models` untuk metadata dan terhubung dengan `RS_DATABASE_URL`.
- **Revisi.** 40 revisi, `0001` (`users_and_roles`) sampai `0040` (`review_flow`), dalam satu rantai linear: setiap `down_revision` adalah revisi sebelumnya. Head-nya adalah `0040`.
- **Kapan dijalankan.** Perintah kontainer C-02 menjalankan `alembic upgrade head` sebelum seeding dan melayani permintaan, pada kedua image API. C-03 tidak pernah menjalankan migrasi; berkas compose root mengandalkan kebijakan restart-nya bila layanan itu berjalan dengan skema lama. Tidak ada pekerjaan migrasi terpisah.
- **Objek yang hanya ada di migrasi.** Penjaga log audit (fungsi `riftscope_audit_block()` dan trigger `audit_log_no_update`, `audit_log_no_delete`, `audit_log_no_truncate`, migrasi `0002`); ekstensi `pg_trgm` dan indeks trigram `ix_audit_log_search` (migrasi `0017`).
- **Penggantian nama.** Migrasi `0018` mengganti "engagement" menjadi "project" pada tabel, kolom, tipe, constraint, dan indeks sebagai perubahan metadata saja. Hash audit tetap mencakup kolom tersebut dengan kunci aslinya `engagement_id`, sehingga baris-baris lama tetap terverifikasi (`api/app/audit.py`, `_content`).
- **Keterbalikan (reversibility).** Setiap revisi memiliki `downgrade`. CI menjalankan `alembic upgrade head` lalu `alembic downgrade base` terhadap PostgreSQL 16 pada setiap push ke `main` dan setiap pull request.

**Sumber:** `api/alembic.ini`, `api/alembic/env.py`, `api/alembic/versions/` (ke-40 berkas), `api/Dockerfile`, `deploy/Dockerfile.api`, `compose.yaml`, `api/app/audit.py`, `.github/workflows/ci.yml`

### 5.4 Data sensitif dan enkripsi

**Kunci yang diturunkan dari `RS_SECRET_KEY`.** Satu rahasia melindungi tiga hal:

| Penggunaan | Mekanisme | Kode |
|---|---|---|
| Cookie sesi | JWT HS256 yang ditandatangani dengan `RS_SECRET_KEY` itu sendiri | `api/app/security.py` (`create_session_token`, `decode_session_token`) |
| Cookie status OIDC (`rs_oidc`) | Middleware sesi Starlette, ditandatangani (tidak dienkripsi) dengan `RS_SECRET_KEY`, berlaku 600 detik | `api/app/main.py` |
| Rahasia yang disimpan di basis data | Fernet (AES-128-CBC dengan HMAC-SHA256, token berversi; perusakan menyebabkan kegagalan tertutup) dengan kunci yang diturunkan melalui HKDF-SHA256 dari `RS_SECRET_KEY` (tanpa salt, info `riftscope.target-auth.v1`, 32 byte) | `api/app/crypto.py` (`_fernet`, `encrypt_json`, `encrypt_bytes`) |

Kunci Fernet mengenkripsi tepat empat hal: kredensial target (`targets.auth_secret_enc`), secret penandatanganan webhook (`notification_channels.secret_enc`), token API pelacak isu (`tracker_connections.secret_enc`), dan token instans Update Server (`system_state.update_token_enc`). Tidak satu pun dikembalikan oleh API. Worker memerlukan `RS_SECRET_KEY` yang sama karena worker mendekripsi kredensial target untuk login.

**Hash.**

| Data | Algoritma | Catatan |
|---|---|---|
| Kata sandi pengguna | Argon2 melalui `PasswordHasher` dari argon2-cffi dengan nilai bawaan pustaka | Panjang minimum 12 bila ditetapkan oleh seseorang; hash tiruan yang tetap menyamakan waktu untuk akun yang tidak dikenal; akun khusus SSO tidak memiliki hash (`api/app/security.py`) |
| Token API | SHA-256 dari token, ditambah prefiks tampilan 11 karakter | Hash cepat sengaja digunakan: token berisi 256 bit acak, bukan dipilih oleh orang (`api/app/api_tokens.py`) |
| Log audit | Rantai SHA-256: hash setiap baris mencakup hash sebelumnya dan JSON kanonis dari field-fieldnya; `GET /api/audit/verify` menelusuri rantai tersebut | `api/app/audit.py` |
| Body webhook | HMAC-SHA256 dengan secret kanal, dikirim sebagai `X-RiftScope-Signature` | `api/app/notify.py` (`sign`) |
| Dokumen, spesifikasi, APK, bundel, paket | SHA-256 dicatat untuk integritas dan identifikasi | `api/app/documents.py`, `api/app/apk/`, `api/app/offline/` |
| Identitas temuan | SHA-256 dari ID target, endpoint, parameter, dan CWE | `api/app/scanning/normalize.py` (`fingerprint`) |

**Data sensitif lainnya.** Bukti diredaksi sebelum disimpan dan sebelum mencapai model, dengan satu peredaksi (`api/app/redaction.py`). Kredensial dihapus dari log permintaan dan bukti (`ScopedHttpClient._scrub`). Rahasia yang ditemukan di APK disimpan dalam keadaan tersamarkan. Semua data lain di basis data (dokumen, laporan, temuan, spesifikasi) disimpan tanpa enkripsi: perlindungan saat tersimpan (at rest) diserahkan kepada basis data dan volumenya.

**Persyaratan kunci** (`Settings.secret_key_problem`, diperiksa oleh `create_app` dan oleh worker): nilai yang diawali `change-me` ditolak di mana pun; di luar lingkungan pengembangan, nilai yang diawali `dev-` atau lebih pendek dari 32 karakter ditolak. Setiap `RS_ENV` yang bukan `development`, `dev`, `local`, `test`, `testing`, atau `ci` dianggap produksi.

**Kehilangan atau merotasi `RS_SECRET_KEY`.** Tidak ada alat enkripsi ulang dan tidak ada dukungan untuk kunci lama di samping kunci baru (OI-08). Dengan kunci baru:

| Butir | Efek | Pemulihan |
|---|---|---|
| Sesi | Setiap sesi menjadi tidak valid; semua orang masuk kembali | Tidak diperlukan |
| Proses masuk OIDC yang sedang berlangsung | Gagal (`sso_failed`) | Coba lagi |
| Kredensial target | Didekripsi menjadi kosong (`target_auth._stored_secret`); pemindaian terautentikasi atas target tersebut gagal pada tahap login ("authentication is misconfigured") dan uji loginnya melaporkan bahwa autentikasi yang tersimpan tidak dapat digunakan | Masukkan kembali kredensial setiap target |
| Secret webhook | Pengiriman gagal secara permanen ("the signing secret could not be decrypted") | Masukkan kembali secret-nya |
| Token pelacak isu | Panggilan ke pelacak gagal ("the stored tracker token could not be decrypted; enter it again") | Masukkan kembali tokennya |
| Token instans Update Server | Dianggap tidak ada; aktivasi daring atau pemeriksaan berikutnya melakukan registrasi ulang, yang dapat ditolak server dengan `registration_exists` sampai vendor melepaskan registrasi lama | Minta vendor untuk melepaskannya |
| Tidak terpengaruh | Kata sandi, token API, rantai audit, verifikasi lisensi dan bundel (kunci publik vendor), data yang tidak dienkripsi | |

**Sumber:** `api/app/crypto.py`, `api/app/security.py`, `api/app/api_tokens.py`, `api/app/audit.py`, `api/app/notify.py`, `api/app/config.py` (`secret_key_problem`, `_DEVELOPMENT_ENVS`), `api/app/main.py`, `api/app/worker.py`, `api/app/target_auth.py`, `api/app/trackers/service.py`, `api/app/offline/online.py`, `api/app/redaction.py`, `api/app/scanning/normalize.py`, `api/app/models.py`

### 5.5 Penyimpanan berkas

| Lokasi | Isi | Ditulis oleh | Dibaca oleh | Masa simpan |
|---|---|---|---|---|
| Direktori data PostgreSQL (volume `db-data` di `/var/lib/postgresql/data`) | Setiap tabel, termasuk byte dokumen (`documents.data`), spesifikasi (`spec_documents.data`), dan laporan (`reports.data`), serta dokumen lisensi mentah | C-02, eksekutor | C-02, eksekutor | Persisten |
| `RS_OFFLINE_DATA_DIR/<bundle_version>/` | Konten bundel v1 yang terverifikasi beserta `_manifest.json`-nya | C-02 (impor) | Eksekutor, C-02 | Persisten |
| `RS_OFFLINE_DATA_DIR/packages/<package>/<sequence>/` | Rilis paket definisi yang terpasang dengan `_manifest.json`; templat Nuclei dibongkar di bawah `templates/` | C-02 (impor, pemeriksaan manual), eksekutor (pemeriksaan otomatis) | Eksekutor, C-02 | Persisten; empat terbaru disimpan |
| `RS_OFFLINE_DATA_DIR/nuclei-templates-uploaded/` | Set templat Nuclei yang diunggah langsung | C-02 | Eksekutor | Sampai diganti atau dihapus (`DELETE /api/system/nuclei-templates`) |
| `RS_OFFLINE_DATA_DIR/apk-jobs/<analysis-id>.apk` | APK yang menunggu analisis mendalam (mode direktori `0700`) | C-02 | Eksekutor | Sampai pekerjaan selesai |
| `RS_NUCLEI_TEMPLATES_DIR` (opsional) | Set templat Nuclei yang dipasang (mount) oleh operator; diutamakan | Operator | Eksekutor | Dikelola operator |
| `<temp>/riftscope-uploads/` | Unggahan per bagian (`<id>.part`, `<id>.json`) | C-02 | C-02 | Sampai diklaim, atau setelah satu jam tidak aktif |
| `<temp>/rs-nuclei-<pid>-*`, `rs-zap-<pid>-*`, `rs-decompile-<pid>-*` | Direktori kerja program eksternal | Eksekutor | Eksekutor | Sampai eksekusi berakhir |
| `<temp>/riftbundle-*`, `riftdef-*`, `riftupdate-*`; direktori staging `.import-*` dan `.install-*` di samping tujuannya di bawah `RS_OFFLINE_DATA_DIR` | Verifikasi bundel, unduhan, dan pemasangan bertahap | C-02, eksekutor | Sama | Sampai langkahnya selesai |

`RS_OFFLINE_DATA_DIR` bernilai bawaan `offline-data` (relatif terhadap direktori kerja); ketiga berkas compose menetapkannya ke `/data/offline` pada volume bernama (`content-data` di `compose.yaml`, `offline-data` di berkas deploy). Dengan worker terpisah, volume harus di-mount di C-02 dan C-03, seperti yang dilakukan `compose.yaml`. Direktori staging unggahan berada di direktori sementara kontainer, bukan di volume bersama (OI-18). Cadangkan basis data dan volume konten bersama-sama (RS-AM §9).

**Sumber:** `api/app/config.py` (`offline_data_dir`, `nuclei_templates_dir`), `api/app/offline/service.py`, `api/app/offline/packages.py` (`root_dir`, `release_dir`), `api/app/scanning/nuclei.py` (`uploaded_dir`, `resolve_templates_dir`), `api/app/apk/pipeline.py` (`jobs_dir`, `job_path`), `api/app/staging.py` (`root`), `api/app/workdirs.py`, `api/app/offline/bundle.py`, `api/app/offline/package.py`, `api/app/offline/updates.py`, `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`

## 6. Antarmuka

### 6.1 REST API

**Konvensi.**

- Setiap rute dipasang di bawah `/api` (`api/app/main.py`). Body berformat JSON, kecuali unggahan berkas (multipart `file`, atau byte mentah untuk satu bagian unggahan) dan formulir lisensi (`file` atau `key`).
- FastAPI menghasilkan dokumen OpenAPI di `GET /api/openapi.json` dan penampil interaktif di `GET /api/docs`. Keduanya menjadi acuan untuk field permintaan dan respons; bagian ini tidak mengulanginya. Keduanya disajikan tanpa autentikasi, sesuai perilaku bawaan FastAPI (OI-17).
- Autentikasi menggunakan cookie sesi, dengan `X-RiftScope-CSRF: 1` pada setiap permintaan yang mengubah status, atau `Authorization: Bearer rs_…` (§4.1).
- Jawaban umum: `401` belum terautentikasi; `403` izin tidak dimiliki (`Missing permission: <permission>`), rute khusus manusia yang diakses dengan token, atau penolakan lisensi dengan `code` (§4.9); `404` juga untuk objek dalam organisasi yang tidak boleh dilihat pengguna (pembatasan cakupan menjawab "tidak ditemukan", bukan "dilarang"); `409` konflik status dan penolakan gerbang dengan `{"message", "reasons"}`; `413` body yang melampaui batas rute; `422` galat validasi dan nilai yang tidak dapat disimpan basis data; `503` dengan `Retry-After` bila permintaan telah menunggu `RS_REQUEST_QUEUE_SECONDS` untuk admission.
- Daftar berhalaman mengembalikan ukuran totalnya di `X-Total-Count`.

**Kelompok rute.** Satu antarmuka per modul router, sesuai urutan pendaftarannya di `api/app/main.py`. "Seseorang" berarti rute tersebut juga menolak token API (`HumanOnly`). Fitur lisensi adalah fitur yang dideklarasikan pada rute dengan `require_feature`; fitur lain diperiksa di handler sebagaimana dicatat.

| ID | Router | Jalur | Rute | Autentikasi dan izin utama | Fitur lisensi |
|---|---|---|---|---|---|
| IF-01 | `routers/health.py` | `/api/health` | 1 | Tidak ada; menjalankan `SELECT 1` | Tidak ada |
| IF-02 | `routers/auth.py` | `/api/auth/config`, `/login`, `/logout`, `/me`, `/password` | 5 | `config`, `login`, `logout` tidak memerlukan autentikasi; `me` pengguna mana pun; `password` seseorang | Tidak ada |
| IF-03 | `routers/oidc.py` | `/api/auth/oidc/login`, `/callback` | 2 | Tidak ada (alur pengalihan browser); `404` bila SSO tidak dikonfigurasi | `sso.provisioning` diperiksa di handler untuk pengguna baru |
| IF-04 | `routers/users.py` | `/api/roles`, `/api/users` | 5 | `users:read`; membuat, mengubah, dan menghapus memerlukan `users:manage` dan seseorang | Batas seat dan `client_portal` (akun client viewer) diperiksa di handler |
| IF-05 | `routers/organizations.py` | `/api/organizations` | 3 | Daftar: `orgs:manage` atau `projects:read` (dibatasi cakupannya); membuat dan mengubah: `orgs:manage` | Batas organisasi diperiksa di handler |
| IF-06 | `routers/projects.py` | `/api/projects` dan di bawahnya: `roe`, `activate`, `destructive-authorization`, `close` | 10 | `projects:read`, `projects:manage`; izin destruktif memerlukan seseorang; penghapusan memerlukan `projects:delete` (Admin) dan seseorang | `scan.destructive` (izin) |
| IF-07 | `routers/targets.py` | `/api/targets`, `/api/projects/{id}/targets` (dan `bulk`), `/api/targets/{id}/…` (`auth`, `auth/test`, `scan-settings`, `verification`, `attempts`, `verify/dns`, `verify/well-known`, `verify/letter`, `ready`, `gate`, `preflight`), `/api/projects/{id}/verify/letter` | 24 | `targets:read`, `targets:manage`, `targets:verify`; uji login dan preflight memerlukan `scans:run`; persetujuan surat memerlukan seseorang | `scan.authenticated` (kredensial, uji login); batas target aktif diperiksa di handler |
| IF-08 | `routers/scans.py` | `/api/targets/{id}/scans`, `/api/projects/{id}/scans`, `/api/scans` dan di bawahnya (`requests`, `approve`, `reject`, `stop`, `compare`) | 10 | Baca: `targets:read`; rencana, persetujuan, penolakan, stop: `scans:run`; persetujuan dan penolakan memerlukan seseorang | `scan`, `focus`, `scan.nuclei`, `scan.zap`, `scan.destructive`, `scan.authenticated` diperiksa di handler |
| IF-09 | `routers/schedules.py` | `/api/targets/{id}/schedules`, `/api/schedules/{id}` dan di bawahnya (`approve`, `enable`, `disable`, `run`) | 9 | Baca: `targets:read`; perubahan: `scans:run`; persetujuan dan jalankan sekarang memerlukan seseorang | `scan.schedules` |
| IF-10 | `routers/scan_presets.py` | `/api/system/scan-presets` | 4 | Baca: `scans:run`; perubahan: `system:manage` | Tidak ada |
| IF-11 | `routers/specs.py` | `/api/targets/{id}/specs` (dan `text`), `/api/targets/{id}/catalog`, `/api/specs/{id}` (dan `approve`), `/api/functions/{id}` | 7 | Baca: `targets:read`; unggah, sunting, setujui: `scans:run`; persetujuan memerlukan seseorang | `focus` |
| IF-12 | `routers/apk.py` | `/api/projects/{id}/apk`, `/api/targets/{id}/apk`, `/api/apk` dan di bawahnya, `/api/system/apk-engines`, `/api/system/apk-rules` | 11 | Baca: `targets:read`, `findings:read`; unggah: `scans:run` (aplikasi baru juga `targets:manage`); mesin APK dan membaca aturan APK: `scans:run`; mengubah aturan APK: `system:manage` | `mobile` (unggah), `focus` (impor endpoint) |
| IF-13 | `routers/uploads.py` | `/api/uploads`, `/api/uploads/{id}` | 3 | Pengguna mana pun; izin untuk jenis berkasnya diperiksa saat unggahan dimulai (`apk`: `scans:run`; `nuclei_templates`, `bundle`: `system:manage`) | Fitur untuk jenis berkasnya (`mobile`, `scan.nuclei`, `content.updates`) diperiksa di handler |
| IF-14 | `routers/findings.py` | `/api/findings` dan di bawahnya, `/api/projects/{id}/findings`, `/api/targets/{id}/findings`, `/api/scans/{id}/findings`, `/api/assignees`, `/api/resolutions` | 15 | `findings:read`; temuan manual `findings:write`; perubahan, konfirmasi tingkat keparahan, penerimaan risiko `findings:triage` (penerimaan risiko memerlukan seseorang); uji ulang `scans:run` | Uji ulang diperiksa di handler (`scan`, `scan.authenticated`) |
| IF-15 | `routers/reports.py` | `/api/projects/{id}/reports`, `/api/reports/{id}` (dan `download`) | 4 | `reports:read`; pembuatan: `reports:generate` | `reports` |
| IF-16 | `routers/offline.py` | `/api/system/entitlements`, `/offline`, `/bundles`, `/license`, `/license/activation`, `/license/activate-online`, `/definitions`, `/definitions/updates`, `/definitions/check` | 11 | Hak penggunaan: setiap pengguna staf (bukan client viewer); semua lainnya `system:manage` | `content.updates` (impor bundel, pemeriksaan); mode otomatis diperiksa di handler |
| IF-17 | `routers/system.py` | `/api/system/scan-state`, `/scan-monitor`, `/kill-switch`, `/resume`, `/scan-engines`, `/nuclei-templates`, `/scan-wordlists`, `/scan-header-rules`, `/scan-settings`, `/scan-config/export`, `/scan-config/import` | 21 | Status pemindaian: `targets:read`; monitor, kill switch, mesin, membaca konfigurasi: `scans:run`; melanjutkan: `scans:run` dan seseorang; mengubah konfigurasi, ekspor, dan impor: `system:manage` | `scan.nuclei` (unggah templat) |
| IF-18 | `routers/scan_config_history.py` | `/api/system/scan-config/history` dan di bawahnya (`preview`, `revert`) | 3 | Baca: `scans:run`; revert: `system:manage` | Tidak ada |
| IF-19 | `routers/notifications.py` | `/api/notifications/meta`, `/channels`, `/channels/{id}` (dan `test`), `/deliveries` | 7 | `system:manage` | `notifications` (membuat, mengubah, menguji) |
| IF-20 | `routers/api_tokens.py` | `/api/tokens`, `/api/tokens/all`, `/api/tokens/{id}` | 4 | Token sendiri: pengguna mana pun; semua token: `users:manage`; pembuatan memerlukan seseorang | `api_tokens` (pembuatan) |
| IF-21 | `routers/suppressions.py` | `/api/findings/{id}/false-positive-rule`, `/api/suppression-rules` | 4 | `findings:triage` | Tidak ada |
| IF-22 | `routers/trackers.py` | `/api/projects/{id}/tracker` (dan `sync`), `/api/findings/{id}/issue` (dan `sync`) | 8 | Baca koneksi: `projects:manage` atau `findings:triage`; menghubungkan, memutuskan: `projects:manage`; mengajukan, sinkronisasi: `findings:triage`; status isu: `findings:read` | `trackers` (menghubungkan, mengajukan, sinkronisasi) |
| IF-23 | `routers/documents.py` | `/api/documents/{id}` | 1 | `projects:read`, dibatasi pada proyek dokumen tersebut | Tidak ada |
| IF-24 | `routers/audit.py` | `/api/audit`, `/api/audit/facets`, `/api/audit/verify` | 3 | `audit:read` | Tidak ada |
| IF-25 | `routers/ai.py` | `/api/ai` dan di bawahnya (`agents`, `stats`, `oversight`, `preview`, `batch`, `proposals`, `approve`, `reject`, `promote`) | 13 | `ai:propose`; persetujuan dan penolakan `ai:approve` dan seseorang; promote `system:manage` dan seseorang; oversight `audit:read` | `ai.models` menentukan mode di handler |

Ke-25 router memuat 188 rute. Matriks peran-ke-izin lengkap ada di RS-AM §6.1; model otorisasi ada di §7.3.

**Sumber:** `api/app/main.py`, `api/app/routers/` (ke-25 modul), `api/app/deps.py`, `api/app/entitlements.py` (`require_feature`, `StaffUser`, `HANDLER_GATED`), `api/app/uploads.py` (`KINDS`), `api/app/admission.py`, `api/app/body_limit.py`

### 6.2 Sistem eksternal

Setiap sistem eksternal bersifat opsional kecuali target pemindaian. Tidak satu pun dihubungi kecuali konfigurasi dalam tabel tersedia.

| ID | Sistem | Arah dan protokol | Pemicu | Diaktifkan oleh | Dari |
|---|---|---|---|---|---|
| IF-26 | Update Server vendor | HTTPS keluar (HTTP hanya di lingkungan pengembangan), tanpa pengalihan, 20 detik per permintaan. `POST /v1/registrations`, `GET /v1/license`, `GET /v1/catalog` (header `X-RiftScope-Engine`), `GET /v1/packages/{name}/{sequence}`, `POST /v1/status`; `Authorization: Bearer <instance token>` setelah registrasi | **Activate online** (Aktifkan secara daring), **Check for updates**, atau pemeriksaan otomatis setelah diaktifkan | `RS_UPDATE_SERVER_URL`, `RS_AIR_GAPPED=false`; untuk definisi, mode pembaruan bukan `off` | C-02 (manual); eksekutor (otomatis) |
| IF-27 | Penyedia identitas OIDC | Pengalihan browser ke endpoint otorisasi; HTTPS keluar dari C-02 untuk dokumen discovery dan penukaran code (Authlib) | Pengguna memilih SSO | `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID`, `RS_OIDC_CLIENT_SECRET`; `RS_OIDC_SCOPES`, `RS_OIDC_PROVIDER_NAME`, `RS_OIDC_AUTO_PROVISION`, `RS_OIDC_DEFAULT_ROLE`; URI pengalihan `RS_PUBLIC_URL/api/auth/oidc/callback` | C-02 |
| IF-28 | Relay SMTP | SMTP keluar dengan STARTTLS (port bawaan 587) atau TLS implisit (port 465) | Pengiriman ke kanal e-mail | `RS_SMTP_HOST`, `RS_SMTP_PORT`, `RS_SMTP_USER`, `RS_SMTP_PASSWORD`, `RS_SMTP_FROM`, `RS_SMTP_STARTTLS` | Thread pengirim C-02 |
| IF-29 | Penerima webhook | `POST` HTTPS keluar berisi dokumen JSON; `X-RiftScope-Signature: sha256=<HMAC-SHA256 hex>` bila secret ditetapkan; dijaga dari SSRF, alamat dipatok, tanpa pengalihan | Peristiwa yang dilanggani (§4.10) dan uji kanal | Kanal webhook; `RS_NOTIFY_ALLOW_HTTP`, `RS_NOTIFY_ALLOW_PRIVATE`, `RS_NOTIFY_TIMEOUT_SECONDS` | Thread pengirim C-02 |
| IF-30 | GitHub Issues | HTTPS keluar ke `https://api.github.com`: `POST /repos/{owner}/{repo}/issues`, `GET …/issues/{number}`, `POST …/issues/{number}/comments`; `Authorization: Bearer` | Pengajuan isu; sinkronisasi per jam dan manual; komentar penutupan | Koneksi pelacak milik proyek dengan token | C-02 |
| IF-31 | Jira | HTTPS keluar ke URL dasar yang dikonfigurasi (REST API v2): `POST /rest/api/2/issue`, `GET /rest/api/2/issue/{key}?fields=status`, `POST /rest/api/2/issue/{key}/comment`; Basic `email:token` atau Bearer; dijaga dari SSRF seperti webhook | Sama dengan IF-30 | Koneksi pelacak milik proyek; dua sakelar `RS_NOTIFY_ALLOW_*` yang sama | C-02 |
| IF-32 | MobSF (C-04) | REST HTTP di jaringan `mobsf`; header `X-Mobsf-Api-Key`: `POST /api/v1/upload`, `/api/v1/scan`, `/api/v1/report_json`, `/api/v1/delete_scan`; `GET /api/v1/scans` sebagai pemeriksaan keterjangkauan | Pekerjaan analisis mendalam APK; status mesin APK | `RS_MOBSF_URL`, `RS_MOBSF_API_KEY`; `RS_MOBSF_TIMEOUT_SECONDS`, `RS_MOBSF_KEEP_SCANS` | Eksekutor (pekerjaan); C-02 (status) |
| IF-33 | Model AI self-hosted | HTTP(S) keluar `POST {RS_AI_BASE_URL}/chat/completions` (kompatibel dengan OpenAI), temperature 0, meminta objek JSON, `Authorization: Bearer` opsional | Seseorang meminta usulan atau batch; tahap tinjauan APK | `RS_AI_MODE=self_hosted`, `RS_AI_BASE_URL`, `RS_AI_MODEL`, `RS_AI_API_KEY`; lisensi `ai.models` (berkas compose root dan Coolify tidak meneruskan semua pengaturan ini ke kontainer, OI-RA-02) | C-02; eksekutor (tinjauan APK) |
| IF-34 | Model AI yang di-hosting | HTTPS keluar melalui SDK `anthropic` ke endpoint bawaannya | Sama dengan IF-33; kode APK hasil dekompilasi hanya dengan `RS_APK_REVIEW_HOSTED=true` atau atas permintaan seseorang | `RS_AI_MODE=anthropic`, `RS_AI_API_KEY`, `RS_AI_MODEL`, `RS_AIR_GAPPED=false`, lisensi `ai.models`, dan paket opsional `anthropic` (OI-02) | C-02; eksekutor (tinjauan APK) |
| IF-35 | Target pemindaian berizin | HTTP dan HTTPS keluar, serta handshake TLS, ke hostname target pada port miliknya sendiri, 80, atau 443 saja; klien bawaan atau proxy ruang lingkup (§4.4) | Pemindaian dan jadwal yang disetujui; uji ulang; uji login; pemeriksaan kepemilikan well-known | Catatan proyek dan target (RoE, jendela, `allow_private_ips`, `allow_metadata_ip`), pengaturan pemindaian per target, Scan configuration | Eksekutor (pemindaian); C-02 (uji ulang, uji login, pemeriksaan kepemilikan) |
| IF-36 | Resolver DNS | DNS keluar melalui resolver kontainer: pencarian TXT di `_riftscope.<hostname>` (dnspython), pencarian alamat untuk setiap keputusan kebijakan (`getaddrinfo`) | Verifikasi kepemilikan; setiap permintaan pemindaian; integrasi keluar | Konfigurasi DNS host | C-02 dan eksekutor |

Apa yang dikirim RiftScope ke Update Server, dan apa yang tidak pernah dikirimnya, tercantum di §4.8. RiftScope memverifikasi semua yang dikembalikan Update Server terhadap kunci vendor tepercaya; US-TSD §6 (repositori UpdateServer, `docs/tsd/TSD.en.md`) otoritatif untuk format yang dihasilkannya.

**Sumber:** `api/app/offline/online.py`, `api/app/offline/updates.py`, `api/app/routers/oidc.py`, `api/app/notify.py`, `api/app/outbound.py`, `api/app/trackers/github.py`, `api/app/trackers/jira.py`, `api/app/apk/mobsf.py`, `api/app/ai/providers/self_hosted.py`, `api/app/ai/providers/anthropic.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/verification.py`, `api/app/config.py`

### 6.3 Format berkas

Bagian ini menyatakan, untuk setiap berkas yang diterima atau dihasilkan RiftScope, apa yang diperiksanya dan apa yang ditolaknya. Untuk format yang dihasilkan Update Server, US-TSD §6 (repositori UpdateServer, `docs/tsd/TSD.en.md`) otoritatif pada tingkat field.

#### IF-37 Berkas lisensi (`.riftlicense`)

- **Arah.** Diterima di `POST /api/system/license` (`file`). RiftScope tidak pernah menerbitkan lisensi; `api/tools/riftlicense.py` menandatangani lisensi untuk pengembangan dan pengujian.
- **Format.** JSON `{"payload": "<canonical JSON string>", "signature": "<base64 Ed25519 signature over payload>", "key_id": "<key ID>"}`. Payload memuat `license_id`, `org`, `target_cap`, `modules`, `issued_at`, `expires_at`, `grace_days`, dan, pada `riftlicense/2`, `format`, `edition`, `term`, `limits`, `add_ons`, serta `instance`, `activation`, dan `updates` yang opsional (`docs/licensing.md` §4).
- **Diverifikasi.** Ukuran paling besar 64 KB; tanda tangan atas byte payload yang persis terhadap kunci vendor tepercaya (§4.9); tipe dan ukuran field (`license_id` paling panjang 100 karakter, `org` paling panjang 200, paling banyak 32 batas yang masing-masing berupa bilangan bulat dari 0 sampai 2.000.000.000, paling banyak 20 add-on (modul tambahan) yang cocok dengan `^[a-z][a-z0-9_.-]{0,63}$`, `instance` yang cocok dengan `rsi_` dan 32 digit heksadesimal huruf kecil, tanggal ISO); pengikatan ke instalasi ini; status terhadap tanggal high-water jam.
- **Ditolak.** Tanda tangan yang tidak terverifikasi, atau tidak ada kunci tepercaya; payload yang rusak formatnya; lisensi yang terikat pada instalasi lain; lisensi yang saat ini tidak valid; lisensi yang diterbitkan sebelum lisensi yang terpasang.
- **Ditoleransi.** Field payload yang tidak dikenal; `edition` yang tidak dikenal (dibaca sebagai lisensi pra-edisi); term yang tidak dikenal (dibaca sebagai `subscription`); nilai batas dan add-on yang tidak dikenal (diabaikan saat hak penggunaan dihitung); `expires_at` yang sangat jauh di masa depan (akhir masa tenggang dibatasi pada tanggal terbesar).

#### IF-38 Kunci lisensi (`RSK1-…`)

- **Arah.** Diterima di `POST /api/system/license` (`key`, paling panjang 8.192 karakter). Diterbitkan oleh Update Server.
- **Format** (`api/app/offline/licensekey.py`, kode yang sama dengan `riftdefs/licensekey.py` milik Update Server menurut docstring-nya). Crockford base32 dalam kelompok lima karakter setelah `RSK1-`. Byte: versi `1` (1 byte), ID kunci (8 byte), tanda tangan Ed25519 (64 byte), payload kanonis yang dikompresi dengan raw deflate dan kamus tetap `ZDICT`, serta CRC-32 big-endian atas semua byte sebelumnya (4 byte).
- **Diverifikasi.** Dibaca sebagaimana orang menempelkannya: tanpa membedakan huruf besar dan kecil, spasi, tanda hubung, dan pemisah baris diabaikan, `O` dibaca sebagai `0`, `I` dan `L` sebagai `1`. CRC-32 diperiksa lebih dulu, sehingga kunci yang salah ketik dilaporkan sebagai salah ketik. Payload dapat mengembang paling besar 64 KB. Dokumen disusun kembali sebagai `{payload, signature, key_id}` dan diverifikasi persis seperti IF-37.
- **Ditolak.** Prefiks atau versi lain, checksum yang buruk, kunci yang terlalu panjang, dan semua yang ditolak IF-37.

#### IF-39 Permintaan aktivasi (`RSR1-…`)

- **Arah.** Dihasilkan oleh RiftScope (`GET /api/system/license/activation`, bila status aktivasi `pending` atau `overdue`); dikirim ke vendor melalui saluran apa pun.
- **Format.** Prefiks `RSR1`, byte versi `1`, JSON kanonis yang dikompresi dengan raw deflate `{"format": "riftactivation-request/1", "license_id", "instance", "org", "engine", "requested_at"}` dengan kamus yang sama, dan CRC-32. Permintaan ini tidak ditandatangani dan tidak rahasia; checksum hanya menangkap salah ketik.

#### IF-40 Kunci aktivasi

- **Arah.** Diterima di `POST /api/system/license`, sebagai kunci IF-38 atau berkas IF-37.
- **Format.** Dokumen lisensi yang sama, ditandatangani ulang oleh vendor dengan `instance` diisi ID instalasi ini.
- **Diverifikasi dan ditolak.** Sama dengan IF-37. Di instalasi lain mana pun, kunci ini tidak valid ("This license is bound to installation …").

#### IF-41 Bundel konten, v1 (`.riftbundle`)

- **Arah.** Diterima di `POST /api/system/bundles` (`system:manage`, lisensi `content.updates`), dikirim utuh (paling besar 512 MB melalui C-05) atau sebagai unggahan per bagian yang telah selesai (paling besar 2 GB, `uploads.MAX_BUNDLE_BYTES`). Update Server milik vendor yang membangun bundel; `api/tools/riftbundle.py` adalah pengemas yang disimpan di repositori ini (README penerapan §7).
- **Format.** Arsip tar yang dikompresi gzip. Dua entri pertama adalah `manifest.json` (JSON kanonis, paling besar 1 MB) dan `manifest.sig` (tanda tangan Ed25519 terpisah, paling besar 4 KB), lalu berkas `content/<path>`. Manifes memuat `schema_version`, `bundle_version`, `created_at`, `key_id`, `counts`, dan `contents` (jalur, jenis, ukuran, SHA-256 per berkas).
- **Diverifikasi.** Tanda tangan sebelum apa pun diekstrak; `schema_version` paling tinggi `1`; `bundle_version` yang cocok dengan `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` dan benar-benar lebih baru daripada bundel aktif; paling banyak 10.000 entri konten berjenis `nvd_cve`, `nuclei_templates`, atau `cwe_owasp`, dengan jalur yang aman dan unik; setiap berkas yang diekstrak ditahan pada ukuran dan hash yang dideklarasikan; hak penggunaan lisensi (§4.8).
- **Ditolak.** Manifes atau tanda tangan yang tidak ada atau salah tempat; tanda tangan yang buruk; skema yang lebih baru ("upgrade RiftScope first"); versi yang sama atau lebih lama; tautan, berkas khusus, entri yang tidak tercantum, tidak aman, atau berulang; ketidakcocokan ukuran atau hash; tidak ada hak penggunaan (`403`, kode `entitlement`).

#### IF-42 Bundel paket, v2

- **Arah.** Diterima di rute yang sama dengan IF-41; entri pertama menentukan verifikator yang membacanya. Dibangun oleh Update Server untuk satu lisensi.
- **Format.** Arsip tar yang dikompresi gzip: `index.json` dan `index.sig` lebih dulu, lalu `packages/<file>.riftdef`. Indeks memuat `format` (`riftbundle/2`), `license_id`, `created_at`, `key_id`, `packages` (berkas, paket, versi, nomor urut, ukuran, SHA-256), dan `revocations`.
- **Diverifikasi.** Tanda tangan indeks sebelum hal lain; formatnya; paling banyak 64 paket dengan nama, versi (`YYYY.MM.DD.N`), nomor urut, ukuran, dan hash yang valid; bahwa `license_id` adalah milik lisensi yang terpasang; lalu setiap paket seperti IF-43.
- **Ditolak secara utuh.** Tanda tangan yang buruk, format `riftbundle/N` yang lebih baru, indeks yang rusak formatnya, bundel milik lisensi lain, atau lisensi tanpa `content.updates`. Paket yang ditolak tidak menghentikan paket lainnya (§4.8).

#### IF-43 Paket definisi (`.riftdef`)

- **Arah.** Diterima di dalam bundel IF-42 atau diunduh dari Update Server (IF-26).
- **Format.** Arsip tar yang dikompresi gzip: `manifest.json` dan `manifest.sig`, lalu `content/<path>`. Manifes memuat `format` (`riftdef/1`), `package`, `version`, `sequence`, `released_at`, `created_at`, `schema`, `min_engine`, `max_engine`, `files`, `counts`, `notes`, dan `key_id` (Lampiran B.1 dokumen persyaratan). Konten yang dibaca build ini: `cve-db` (`cve-db.jsonl`, satu record JSON per baris), `nuclei-templates` (`templates.tar.gz`), dan definisi YAML dengan `apiVersion: defs.riftscope/v1` berjenis `HeaderRuleSet` (`web-rules`), `ProbeList` (`probe-lists`), dan `ApkRuleSet` (`apk-rules`). Jenis lain dalam skema dikenali dan dibiarkan; jenis yang tidak ada dalam skema membuat paket ditolak dengan kode `schema`.
- **Diverifikasi dan ditolak.** Pemeriksaan dan kode penolakan di §4.8, sesuai urutan dalam kode: `unsupported`, `signature` atau `hash`, `revoked`, `engine`, `schema`, `entitlement`, `downgrade`, `validation`.

#### IF-44 Jawaban katalog dan lisensi dari Update Server

- **Arah.** Diterima melalui IF-26.
- **Format.** `GET /v1/catalog` menjawab dengan dokumen `{payload, signature, key_id}` bertanda tangan yang payload-nya memuat `catalog_version`, `license_id`, `instance_id`, `issued_at`, `expires_at`, `license_status`, `updates_until`, `updates_state`, `channel`, `packages` (nama, versi, nomor urut, ukuran, SHA-256), dan `revoked` (paket, nomor urut, alasan). `GET /v1/license` menjawab dengan dokumen IF-37. `POST /v1/registrations` menjawab dengan `instance_token`.
- **Diverifikasi.** Katalog paling besar 2 MB; tanda tangan terhadap kunci vendor tepercaya; `catalog_version` sama dengan 1; `license_id` dan `instance_id` sama dengan milik instalasi ini; belum kedaluwarsa; paling banyak 64 paket dan 10.000 pencabutan, masing-masing berformat benar. Setiap unduhan ditahan pada ukuran dan hash dalam katalog dan paling besar 2 GB.
- **Ditolak.** Apa pun yang gagal dalam pemeriksaan ini; tidak ada yang dipasang dari jawaban seperti itu.

#### IF-45 APK yang diunggah

- **Arah.** Diterima di `POST /api/projects/{id}/apk` dan `POST /api/targets/{id}/apk`, secara utuh atau sebagai unggahan per bagian.
- **Diverifikasi.** Ukuran paling besar `RS_APK_MAX_MB`; nama paket cocok dengan `^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$` untuk aplikasi baru dan sama dengan nama target untuk build baru; semua pembacaan dibatasi (§4.5).
- **Ditolak.** Berkas kosong (`400`); berkas yang bukan APK atau tidak dapat dianalisis (`422`); APK milik aplikasi lain untuk target yang sudah ada (`422`); proyek yang ditutup (`409`); analisis serentak ketiga dalam satu proses API (`429`; unggahan per bagian tetap disimpan untuk dicoba ulang). README menyatakan bahwa App Bundle (`.aab`) dan set split harus dikonversi menjadi APK terlebih dahulu.
- **Disimpan.** Hanya SHA-256 dan hasilnya; berkas dihapus saat pekerjaan analisis mendalamnya berakhir (§5.2).

#### IF-46 Spesifikasi API

- **Arah.** Diterima di `POST /api/targets/{id}/specs` (berkas) dan `POST /api/targets/{id}/specs/text` (ditempel), `scans:run`, lisensi `focus`, paling besar 15 MB; juga dihasilkan sebagai dokumen OpenAPI dari endpoint suatu analisis APK (`POST /api/apk/{id}/endpoints/import`).
- **Format.** OpenAPI dan koleksi Postman (JSON atau YAML), Markdown, DOCX, dan PDF (`SpecFormat`).
- **Diverifikasi.** Diurai di luar event loop tanpa akses jaringan dan tanpa eksekusi kode: pemuat YAML dan JSON yang aman dengan anggaran node (1.000.000 node, 100.000 pasangan gabungan), pengembangan DOCX paling besar 48 MB, paling banyak 5.000 fungsi, batas panjang pada nama, jalur, peran, dan parameter (`api/app/specs/parsers.py`). Fungsi hasil penguraian dimulai dengan status `pending`; hanya fungsi yang disetujui seseorang yang membatasi cakupan pemindaian Focus.
- **Ditolak.** Berkas kosong (`400`), berkas yang terlalu besar (`413`), berkas yang tidak dapat diurai (`422`), dan spesifikasi apa pun untuk target aplikasi seluler (`409`).

#### IF-47 Dokumen bukti (RoE dan surat otorisasi)

- **Arah.** Diterima di `PUT /api/projects/{id}/roe`, `PUT /api/targets/{id}/verify/letter`, dan `PUT /api/projects/{id}/verify/letter`; diunduh di `GET /api/documents/{id}`.
- **Diverifikasi.** Tipe konten yang dideklarasikan `application/pdf`, `image/png`, `image/jpeg`, atau `text/plain`; tidak kosong; paling besar 15 MB. SHA-256 dicatat dan byte-nya disimpan di basis data tanpa dapat diubah.
- **Ditolak.** Tipe konten lain (`415`), berkas kosong (`400`), berkas yang terlalu besar (`413`).

#### IF-48 Arsip templat Nuclei

- **Arah.** Diterima di `POST /api/system/nuclei-templates` (`system:manage`, lisensi `scan.nuclei`), secara utuh atau per bagian, paling besar 300 MB.
- **Diverifikasi.** Arsip `.zip`, `.tar.gz`, `.tgz`, atau `.tar`; nama anggota yang mengandung karakter kontrol ditolak; anggota tar diekstrak dengan filter `data` milik Python; sekurang-kurangnya satu templat `.yaml` atau `.yml`. Arsip ini menggantikan unggahan sebelumnya. Saat eksekusi, setiap templat disaring kembali (§4.4). Tidak ada batas yang diterapkan pada ukuran hasil ekstraksi (OI-19).

#### IF-49 Dokumen konfigurasi pemindaian

- **Arah.** Dihasilkan oleh `GET /api/system/scan-config/export` dan diterima oleh `POST /api/system/scan-config/import` (keduanya `system:manage`; paling besar 8 MB).
- **Format.** JSON dengan `version` (`1`), `settings`, `wordlists` (paling banyak 20.000), `header_rules` (paling banyak 2.000), `presets` (paling banyak 200, atau tidak ada untuk mempertahankan yang sudah ada), dan versi paket aturan yang menjadi dasar pembuatannya (`ScanConfigExport`). Dokumen yang sama disimpan untuk setiap versi konfigurasi.
- **Diverifikasi.** Setiap bagian divalidasi sebelum ada yang berubah; satu entri yang tidak valid menyebabkan seluruh impor ditolak (`422` yang menyebut entri tersebut).

#### IF-50 Keluaran laporan

- **Arah.** Dihasilkan oleh `POST /api/projects/{id}/reports` dan diunduh di `GET /api/reports/{id}/download` (§4.7).
- **Format.** PDF (A4, font disematkan), DOCX, SARIF 2.1.0, JSON RiftScope, CSV, XLSX, dan JSON bulk-create Jira, untuk jenis-jenis di §4.7. Sel CSV dan XLSX yang akan memulai rumus diberi prefiks agar spreadsheet tetap memperlakukannya sebagai teks (`reporting/textsafe.py`, `defuse_formula`). PDF dan DOCX membawa watermark seperti di §4.7 bila lisensi tidak mencakup `reports.unwatermarked`.

**Sumber:** `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/bundle.py`, `api/app/offline/package.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py`, `api/app/offline/updates.py`, `api/app/routers/offline.py`, `api/app/uploads.py`, `api/app/routers/apk.py`, `api/app/routers/specs.py`, `api/app/specs/parsers.py`, `api/app/documents.py`, `api/app/scanning/nuclei.py`, `api/app/routers/system.py`, `api/app/schemas.py` (`ScanConfigExport`), `api/app/reporting/machine.py`, `api/app/reporting/tracker.py`, `api/app/reporting/textsafe.py`, `api/tools/riftlicense.py`, `api/tools/riftbundle.py`, `docs/licensing.md`

### 6.4 Penomoran versi dan kompatibilitas

| Butir | Versi atau skema pada `814d332` | Aturan kompatibilitas | Kode |
|---|---|---|---|
| Versi mesin | `APP_VERSION = "0.1.0"`; nilai yang sama menjadi versi proyek di `api/pyproject.toml` dan `web/package.json` | Dikirim sebagai `engine_version` saat registrasi, sebagai `engine` dalam permintaan aktivasi, dan sebagai `X-RiftScope-Engine` pada permintaan katalog dan status. `min_engine` dan `max_engine` setiap paket dibandingkan dengannya menurut kelompok angka yang dilengkapi hingga empat (`1.3` sama dengan `1.3.0`). Nilai ini juga menjadi `info.version` OpenAPI (OI-14) | `api/app/__init__.py`, `api/app/offline/package.py` (`version_key`, `engine_supports`) |
| REST API | Tanpa versi di jalur; setiap rute di bawah `/api` | API dan SPA dikirim bersama dalam satu build; tidak ada kompatibilitas yang dijanjikan kepada klien eksternal antarbuild, dan tidak ada mekanisme deprekasi | `api/app/main.py` |
| Dokumen lisensi | v1 (tanpa field `format`) dan `riftlicense/2` (ditulis bila ada field v2) | Pembaca mengabaikan field yang tidak dikenal; edisi yang tidak dikenal dibaca sebagai v1; lisensi v1 mempertahankan maknanya (`modules`, `target_cap`). Build yang lebih tua daripada edisi membaca lisensi v2 melalui `modules` dan `target_cap` (`docs/licensing.md` §6) | `api/app/offline/license.py`, `api/app/entitlements.py` (`from_license`) |
| Kunci lisensi dan permintaan aktivasi | Prefiks `RSK1` dan `RSR1`, byte versi `1`, kamus tetap | Kamus lain memerlukan prefiks lain; prefiks yang tidak dikenal ditolak | `api/app/offline/licensekey.py` |
| Bundel konten v1 | `schema_version` 1; `bundle_version` diurutkan menurut kelompok angka (bertanggal, misalnya `2026.10.27`) | Skema yang lebih baru ditolak; hanya versi yang benar-benar lebih baru yang dipasang | `api/app/offline/bundle.py` (`SCHEMA_VERSION`, `_ver_key`) |
| Bundel paket v2 | `format` `riftbundle/2` | `riftbundle/N` yang lebih baru ditolak ("upgrade RiftScope first") | `api/app/offline/package.py` (`BUNDLE_FORMAT`, `check_index`) |
| Paket definisi | `format` `riftdef/1`; `schema` `defs.riftscope/v1`; versi `YYYY.MM.DD.N`; satu nomor urut per paket | Rentang mesin, skema, dan anti-rollback berdasarkan nomor urut (§4.8) | `api/app/offline/package.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py` |
| Katalog Update Server | `catalog_version` 1 | Nilai lain ditolak ("upgrade RiftScope first") | `api/app/offline/updates.py` (`read_catalog`) |
| Dokumen konfigurasi pemindaian | `version` 1 | Divalidasi secara penuh saat impor | `api/app/schemas.py` (`ScanConfigExport`) |
| Skema basis data | Head Alembic `0040` | Dimigrasikan maju saat API dijalankan; worker yang dibangun dari image yang lebih baru tidak boleh berjalan sebelum migrasi (README penerapan) | `api/alembic/versions/` |
| Hash audit | Set field tetap, termasuk kunci historis `engagement_id` | Mengubahnya akan merusak verifikasi baris yang sudah ada; `tests/test_audit.py::test_hash_format_is_frozen` menjaganya | `api/app/audit.py` (`_content`) |

**Sumber:** `api/app/__init__.py`, `api/pyproject.toml`, `web/package.json`, `api/app/main.py`, `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/bundle.py`, `api/app/offline/package.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py`, `api/app/offline/updates.py`, `api/app/schemas.py`, `api/app/audit.py`, `api/tests/test_audit.py`, `docs/licensing.md`, `deploy/README.md`

### Butir terbuka dari tinjauan Bagian A (koordinator menggabungkannya ke Lampiran C)

Butir terbuka yang diangkat oleh tinjauan independen atas front matter dan §1–§6. Pengenalnya bersifat sementara (`OI-RA-NN`); pengenal tersebut dinomori ulang ke dalam urutan `OI-NN` saat tabel ini digabungkan ke Lampiran C, dan rujukan kepadanya di §2.3.2, §3.4, §4.2, §4.4, §4.8, dan §6.2 dinomori ulang bersamanya.

| ID | Jenis | Deskripsi | Sumber | Tindakan yang disarankan |
|---|---|---|---|---|
| OI-RA-01 | Kesenjangan | Batas impor paket AI hanya berlaku untuk impor langsung. Tidak ada modul di `api/app/ai/` yang mengimpor `app.scanning.transport`, `app.scanning.egress_proxy`, atau `app.scanning.engines`, tetapi agen planner mengimpor `app.scanning.planner`, yang mengambil konstanta dari `app.scanning.transport` dan mengimpor `checks`, `crawl`, `tls_check`, dan `destructive`, yang juga mengimpor transport tersebut. Tidak ada kode pengirim lalu lintas yang dipanggil (§2.3.2), tetapi uji batas impor seperti yang diusulkan di OI-06 akan gagal kecuali dibatasi pada impor langsung | `api/app/ai/agents/planner.py`, `api/app/scanning/planner.py`, `api/app/scanning/transport.py` | Pindahkan konstanta bersama keluar dari `app.scanning.transport` lalu uji seluruh graf impor, atau catat bahwa batas tersebut hanya mencakup impor langsung |
| OI-RA-02 | Kesenjangan | `compose.yaml` di root tidak meneruskan pengaturan `RS_AI_*` apa pun ke `api` atau `worker`, dan `deploy/docker-compose.coolify.yml` hanya meneruskan `RS_AI_ENABLED` dan `RS_AI_MODE` (bukan `RS_AI_BASE_URL`, `RS_AI_API_KEY`, atau `RS_AI_MODEL`). Compose membaca `.env` hanya untuk mengisi berkas compose, dan `api/.dockerignore` mengecualikan `.env` dari image, sehingga nilai yang hanya ditetapkan di `.env` tidak pernah sampai ke kontainer dan lapisan AI tetap menggunakan proposer bawaan. Dengan worker terpisah, worker menjalankan tahap tinjauan APK dan memerlukan nilai yang sama dengan API. `deploy/README.md` ("Deploy on Coolify") menyatakan bahwa menetapkan `RS_AI_MODE` bersama `RS_AI_BASE_URL` atau `RS_AI_API_KEY` sudah cukup. Hanya berkas luring yang meneruskannya, melalui `env_file` | `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/.dockerignore`, `deploy/README.md`, `api/app/config.py` | Teruskan pengaturan `RS_AI_*` ke `api` dan `worker` di kedua berkas compose, atau dokumentasikan perubahan tersebut di RS-AM; pastikan perilaku Coolify pada penerapan yang berjalan |
| OI-RA-03 | Pertanyaan | Docstring modul `app.verification` menyatakan bahwa berkas well-known harus sama dengan token (`== token`). `check_well_known` menerima setiap jawaban `200` yang body-nya, setelah dipotong menjadi 4.096 karakter, memuat token tersebut; pemeriksaan DNS juga menerima record TXT yang memuatnya | `api/app/verification.py` (`check_well_known`, `check_dns_txt`) | Pemilik keamanan memutuskan apakah pencocokan berdasarkan kandungan (containment) memang disengaja; selaraskan docstring atau pemeriksaannya |
| OI-RA-04 | Ketidaksesuaian | Docstring modul `app.offline.packages` mencantumkan pemeriksaan penolakan dengan `schema` setelah `entitlement` dan `downgrade`. `_install_one` memeriksa `schema` tepat setelah `engine`, sebelum `entitlement` dan `downgrade`; §4.8 dan IF-43 mengikuti kode | `api/app/offline/packages.py` (`_install_one`) | Perbaiki docstring |
| OI-RA-05 | Kesenjangan | `deploy/Dockerfile.api` membangun dari root repositori dan menyalin `api/` secara utuh, setelah membuat virtual environment. Repositori tidak memiliki `.dockerignore` di root (hanya `api/.dockerignore`, yang berlaku bila `api/` menjadi konteks build, seperti pada `compose.yaml`). Akibatnya, `api/.env` lokal (berkas yang dijelaskan `api/.env.example` untuk pengembangan lokal), `api/.venv`, dan `api/tests` ikut tersalin ke image deploy: `.venv` lokal digabungkan di atas virtual environment image, dan pemuat pengaturan membaca `/app/.env` untuk setiap nilai `RS_*` yang tidak ditetapkan oleh lingkungan | `deploy/Dockerfile.api`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `api/.dockerignore`, `api/.env.example`, `api/app/config.py` (`Settings`) | Tambahkan `.dockerignore` untuk konteks build root repositori yang mengecualikan `.env`, `.venv`, dan `tests`; bangun image rilis dari checkout yang bersih |
| OI-RA-06 | Pertanyaan | Kill switch tidak menghentikan pemeriksaan kepemilikan well-known. `_run_check` (`POST /api/targets/{id}/verify/well-known`) tidak memeriksa kill switch maupun gerbang (target belum terverifikasi) dan hanya menerapkan kategori alamat dari `verification.address_allowed`, bukan jendela otorisasi atau ruang lingkup port. Kill switch dimaksudkan untuk menghentikan semua pemindaian (`engage_kill_switch`), dan uji ulang serta uji login ditolak selama kill switch aktif | `api/app/routers/targets.py` (`_run_check`, `verify_well_known`), `api/app/verification.py` (`HttpxFetcher`, `address_allowed`), `api/app/routers/system.py` (`engage_kill_switch`) | Pemilik memutuskan apakah pemeriksaan kepemilikan ditolak selama kill switch aktif; catat keputusannya |

**Sumber:** sebagaimana tercantum per baris
