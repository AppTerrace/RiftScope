# Dokumen Spesifikasi Teknis RiftScope (Technical Specification Document, TSD)

| Bidang | Nilai |
|---|---|
| ID Dokumen | RS-TSD |
| Judul | Dokumen Spesifikasi Teknis RiftScope |
| Produk | RiftScope |
| Build yang didokumentasikan | `AppTerrace/RiftScope` commit `8dd5ece` (2026-11-15) |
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
| 0.9 | 2026-11-15 | Disusun dengan bantuan AI (Claude Code), menunggu tinjauan manusia | Draf lengkap pertama, diverifikasi terhadap commit `8dd5ece` |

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

- Lampiran A. Matriks ketertelusuran persyaratan
- Lampiran B. Glosarium
- Lampiran C. Butir terbuka dan ketidaksesuaian
- Lampiran D. Catatan verifikasi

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

**Build yang didokumentasikan.** `AppTerrace/RiftScope` commit `8dd5ece` ("users: enabling an account revokes tokens it kept from before", 2026-11-15 11:02 +0000) pada branch `claude/jolly-bohr-bkk78o`. Build ini adalah commit `814d332` ("Merge pull request #62", 2026-11-14 19:44 +0700), saat branch tersebut identik dengan `main`, ditambah dua perubahan kode: `4a246de` (menonaktifkan akun mencabut token API-nya) dan `8dd5ece` (mengaktifkan akun mencabut token yang masih dimilikinya dari sebelumnya). Commit di antaranya hanya mengubah dokumentasi dan skrip audit dokumentasi (`tools/docs/check_docs.py`).

**Metode.** Setiap pernyataan dalam dokumen ini diperiksa secara manual (desk check) terhadap kode sumber pada commit `814d332`, dan setiap pernyataan yang terdampak oleh `4a246de` dan `8dd5ece` diperiksa ulang pada `8dd5ece` (Lampiran D):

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
| Paket AI tidak memanggil kode apa pun yang mengirim lalu lintas ke target. Tidak ada modul di `api/app/ai/` yang mengimpor `app.scanning.transport`, `app.scanning.egress_proxy`, atau `app.scanning.engines` secara langsung; agen planner memuat `app.scanning.transport` hanya secara tidak langsung, melalui planner deterministik (`app.scanning.planner`), yang membaca konstanta darinya. Penyedia (provider) AI hanya memanggil endpoint model yang dikonfigurasi | `api/app/ai/providers/self_hosted.py`, `api/app/ai/providers/anthropic.py`, `api/app/ai/agents/planner.py` (pemeriksaan manual dengan `grep` atas impor) | Tidak ada. Tidak ada uji yang memastikan batas impor (OI-06, OI-54) |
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

**Kedua image API berbeda** (OI-04). `api/Dockerfile` berjalan sebagai `USER riftscope` (uid 10001) dan menjalankan uvicorn tanpa `exec`. `deploy/Dockerfile.api` menambahkan `postgresql-client`, menetapkan `RS_ENV=production`, `RS_AIR_GAPPED=true`, dan `UV_OFFLINE=1` di dalam image, dijalankan melalui `deploy/api-entrypoint.sh` (yang menyerahkan `/data/offline` kepada pengguna layanan lalu melepaskan hak root dengan `setpriv`), dan menjalankan uvicorn dengan `exec` sehingga uvicorn menerima sinyal penghentian. Hanya build `api/Dockerfile` yang memberlakukan `api/.dockerignore`; `deploy/Dockerfile.api` menyalin `api/` dari root repositori (OI-58). Kedua image memasang Node 22, Chromium dari arsip Debian, Playwright 1.49.1, Nuclei 3.11.1 dan ZAP 2.17.0 (masing-masing diperiksa terhadap SHA-256 yang dipublikasikan), jadx 1.5.1 dan apktool 2.11.1 (tanpa checksum), semuanya secara best-effort.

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

**Token API** (`api/app/api_tokens.py`). Token berupa `rs_` yang diikuti 43 karakter aman-URL (256 bit acak). Token hanya ditampilkan satu kali. Basis data menyimpan hash SHA-256-nya dan prefiks tampilan 11 karakter. Masa berlaku bawaan adalah 90 hari dan paling lama 365 hari; seorang pengguna memiliki paling banyak 25 token aktif. Token bertindak sebagai penggunanya dengan peran pengguna saat ini; token baca-saja hanya dapat mengirim `GET`, `HEAD`, dan `OPTIONS`. Token berhenti berfungsi bila dicabut atau kedaluwarsa, dan ditolak selama penggunanya tidak aktif. Perubahan status aktif pengguna mencabut setiap token miliknya yang masih berfungsi (`api_tokens.revoke_all`, satu entri audit `api_token.revoke` per token): menonaktifkan akun mencabut token tersebut, dan mengaktifkannya mencabut setiap token yang masih dimiliki akun yang dinonaktifkan oleh build sebelum `4a246de`, sehingga tidak ada token yang kembali berfungsi bersama akun. Token yang sudah kedaluwarsa dibiarkan apa adanya. Penggantian kata sandi, penguncian akun, atau dinonaktifkannya proses masuk dengan kata sandi tidak memengaruhi token. Token ditolak di setiap rute khusus manusia (`deps.require_human`): menyetujui atau menolak rencana pemindaian atau usulan AI, mempromosikan usulan ke pustaka, menyetujui jadwal atau menjalankannya sekarang, menyetujui surat atau katalog fungsi (serta memutuskan fungsi satu per satu, yang diperiksa di handler), menerima risiko, memberikan izin pengujian destruktif, melanjutkan setelah kill switch, membuat, mengubah, atau menghapus pengguna, membuat token, mengganti kata sandi sendiri, dan menghapus proyek. Membuat token memerlukan seseorang dan fitur lisensi `api_tokens`.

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
3. `well_known`: `GET <origin>/.well-known/riftscope-challenge.txt` harus menjawab `200` dengan body yang memuat token tersebut (OI-56). Pengambil (fetcher) me-resolve host, menolak alamat privat, loopback, link-local, reserved, dan metadata kecuali diotorisasi oleh proyek (kategori yang sama dengan kebijakan egress pemindaian), hanya terhubung ke alamat yang telah diperiksa, dan membaca paling banyak 4.096 karakter.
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

**Lalu lintas ke target di luar jalur ini.** Tiga rute API mengirim lalu lintas ke target dari C-02 sendiri, bahkan ketika C-03 yang mengeksekusi pemindaian: uji ulang (`POST /api/findings/{id}/retest`, dijalankan di thread proses API), uji login (`POST /api/targets/{id}/auth/test`), dan pemeriksaan kepemilikan well-known. Uji ulang dan uji login melewati gerbang, kill switch, dan kebijakan egress yang sama. Pemeriksaan well-known dijalankan sebelum target terverifikasi, sehingga tidak melewati gerbang maupun kill switch; pemeriksaan ini hanya menerapkan aturan alamat di §4.2 (OI-03, OI-59). MobSF (C-04) sama sekali tidak berada di belakang proxy ruang lingkup; tata letak root mengisolasinya di jaringan internal.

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

**Pemasangan v2** (`packages.import_file`, `packages.apply`). Indeks harus menyebut ID lisensi yang terpasang; jika tidak, seluruh bundel ditolak. Di bawah advisory lock PostgreSQL (satu impor atau pemeriksaan pada satu waktu), daftar pencabutan diterapkan lebih dulu, lalu setiap paket diputuskan secara terpisah. Menurut urutan dalam kode (OI-57), sebuah paket ditolak dengan suatu kode bila:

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

**Aktivasi.** Lisensi dengan `"activation": "required"` dan tanpa `instance` berfungsi selama 30 hari (`ACTIVATION_GRACE_DAYS`) sejak hari ID lisensinya pertama kali dipasang di instalasi ini, dinilai berdasarkan penanda tanggal tertinggi (clock high-water mark), sehingga memasang ulang maupun memundurkan jam tidak memulai ulang jendela tersebut. Setelah itu, instalasi berjalan sebagai Community sampai lisensi diikat. Lisensi yang sudah menyebut instalasi ini tidak memerlukan aktivasi. Status aktivasi (`service.activation`): `none`, `not_required`, `pending`, `overdue`, atau `activated`.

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
| `SystemState` (`system_state`) | Baris tunggal: kill switch, penanda tanggal tertinggi (clock high-water mark) lisensi, ID instalasi (`rsi_…`), token instans Update Server yang terenkripsi | Primary key integer 1 |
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
| IF-33 | Model AI self-hosted | HTTP(S) keluar `POST {RS_AI_BASE_URL}/chat/completions` (kompatibel dengan OpenAI), temperature 0, meminta objek JSON, `Authorization: Bearer` opsional | Seseorang meminta usulan atau batch; tahap tinjauan APK | `RS_AI_MODE=self_hosted`, `RS_AI_BASE_URL`, `RS_AI_MODEL`, `RS_AI_API_KEY`; lisensi `ai.models` (berkas compose root dan Coolify tidak meneruskan semua pengaturan ini ke kontainer, OI-55) | C-02; eksekutor (tinjauan APK) |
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
- **Diverifikasi.** Ukuran paling besar 64 KB; tanda tangan atas byte payload yang persis terhadap kunci vendor tepercaya (§4.9); tipe dan ukuran field (`license_id` paling panjang 100 karakter, `org` paling panjang 200, paling banyak 32 batas yang masing-masing berupa bilangan bulat dari 0 sampai 2.000.000.000, paling banyak 20 add-on (modul tambahan) yang cocok dengan `^[a-z][a-z0-9_.-]{0,63}$`, `instance` yang cocok dengan `rsi_` dan 32 digit heksadesimal huruf kecil, tanggal ISO); pengikatan ke instalasi ini; status terhadap penanda tanggal tertinggi (clock high-water mark).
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
## 7. Desain keamanan

Bagian ini menjelaskan cara RiftScope melindungi asetnya, serta di mana setiap perlindungan diimplementasikan dan diuji. Bagian ini mendefinisikan kontrol keamanan `SEC-01` sampai `SEC-40` (register di §7.8). Perilaku yang menjadi sasaran kontrol tersebut dijelaskan di §4: proses masuk di §4.1, otorisasi target di §4.2, siklus hidup pemindaian di §4.3, proxy keluar (egress proxy) di §4.4, bantuan AI di §4.6, definisi di §4.8, dan lisensi di §4.9. Matriks peran dan izin (permission) yang lengkap ada di RS-AM §6 ([RS-AM](../admin-manual/ADMIN-MANUAL.en.md)); bagian ini hanya menjelaskan modelnya dan titik penegakannya. Pengaturan disebut namanya di sini; referensi lengkapnya ada di RS-AM §5.2.

Modul backend disebut berdasarkan path modul Python-nya di bawah `api/app/` (misalnya `app.scanning.egress_proxy`). Kontainer memakai pengenal tetap `C-01 db`, `C-02 api`, `C-03 worker`, `C-04 mobsf`, dan `C-05 web`. *Eksekutor pemindaian* adalah proses yang menjalankan pemindaian: `C-03 worker` bila `RS_SCAN_WORKER=external` (`compose.yaml` root), selain itu `C-02 api` (`RS_SCAN_WORKER=embedded`, nilai bawaan yang dipertahankan oleh berkas compose luring dan Coolify).

### 7.1 Ringkasan model ancaman

Model ancaman di bawah ini adalah ringkasan tingkat desain yang disusun dari kode pada commit `814d332`. Model ini mengikuti STRIDE: Spoofing (pemalsuan identitas), Tampering (perusakan data), Repudiation (penyangkalan), Information disclosure (pengungkapan informasi), Denial of service (penolakan layanan), dan Elevation of privilege (peningkatan hak akses). Label `B1` sampai `B7` menamai batas kepercayaan di dalam bagian ini saja; label tersebut bukan pengenal yang berlaku di seluruh dokumen.

#### 7.1.1 Aset

| Aset | Mengapa penting | Lokasinya |
|---|---|---|
| Catatan otorisasi target | Menentukan apa yang boleh dipindai: Rules of Engagement (RoE) yang ditandatangani, verifikasi kepemilikan, jendela otorisasi, dan izin pengujian destruktif | Tabel `projects`, `targets`, dan `documents` di `C-01 db` |
| Kemampuan lalu lintas keluar pemindaian | Lalu lintas ke sistem yang tidak diotorisasi siapa pun adalah pemindaian tanpa izin, yang melanggar hukum | Eksekutor pemindaian (`C-03 worker`, atau `C-02 api` dalam mode embedded) dan, untuk uji ulang, uji login, serta pemeriksaan kepemilikan, `C-02 api` |
| Temuan, bukti, dan laporan | Data kerentanan rahasia milik organisasi yang diases | `C-01 db` |
| Rahasia tersimpan | Kredensial login target, rahasia penandatanganan webhook, token pelacak isu, dan token instans Update Server | `C-01 db`, terenkripsi (§7.5) |
| `RS_SECRET_KEY` | Menandatangani setiap sesi dan menjadi dasar penurunan kunci yang mengenkripsi rahasia tersimpan. Siapa pun yang memegangnya dapat masuk sebagai siapa saja | Lingkungan `C-02 api` dan `C-03 worker` |
| Kredensial pengguna | Hash kata sandi, hash token API, dan cookie sesi | `C-01 db`; penyimpanan cookie peramban |
| Log audit | Akuntabilitas atas proses masuk, persetujuan, pemberian izin, dan perubahan konfigurasi | Tabel `audit_log` di `C-01 db` |
| Akar kepercayaan vendor dan status lisensi | Menentukan edisi, batas, dan apakah definisi dapat dipasang | `api/vendor-keys/` di dalam image, `RS_VENDOR_PUBLIC_KEY`, `C-01 db` |
| Konten definisi | Menentukan apa yang diuji oleh pemindaian (daftar probe, aturan header, templat Nuclei, data CVE, klasifikasi aturan APK) | Volume `RS_OFFLINE_DATA_DIR` dan `C-01 db` |
| APK yang diunggah | Kekayaan intelektual pemilik aplikasi | `RS_OFFLINE_DATA_DIR/apk-jobs` sampai job analisis mendalam selesai; `C-04 mobsf` sampai laporannya dibaca (kecuali `RS_MOBSF_KEEP_SCANS=true`) |

#### 7.1.2 Aktor

| Aktor | Tingkat kepercayaan | Cara menjangkau RiftScope |
|---|---|---|
| Pengguna yang sudah masuk (Admin, Lead, Tester, Developer, Client viewer) | Dipercaya dalam batas izin perannya dan, bila disematkan ke sebuah organisasi, hanya untuk organisasi itu | Aplikasi web melalui `C-05 web` |
| Pipeline CI | Bertindak sebagai pemilik token; tidak dapat menyetujui atau memberi izin (`SEC-11`) | `Authorization: Bearer rs_…` |
| Klien jaringan tanpa autentikasi | Tidak dipercaya | Port `C-05 web` yang dipublikasikan: proses masuk, `/api/auth/config`, `/api/health`, rute OIDC, `/api/docs` |
| Orang dalam yang melampaui wewenangnya | Terautentikasi, mungkin berniat jahat | Rute apa pun yang diizinkan perannya |
| Target yang bermusuhan atau telah disusupi | Sumber data yang tidak dipercaya | Respons terhadap pemindaian, uji ulang, dan pemeriksaan verifikasi; jawaban DNS untuk namanya |
| Berkas berbahaya | Tidak dipercaya | Unggahan APK, bundel konten, arsip templat Nuclei, dokumen, spesifikasi API |
| Vendor (Update Server dan kunci penandatanganannya) | Penanda tangan tepercaya | Lisensi, bundel, dan paket bertanda tangan; API instans `/v1` saat daring |
| Layanan eksternal | Dipercaya sebagian | Penyedia identitas OIDC, penyedia AI, penerima webhook, Jira atau GitHub, relai SMTP |
| MobSF | Program pihak ketiga, dipercaya sebagian | Menerima APK dari eksekutor dan mengembalikan laporan JSON |
| Administrator host | Dipercaya penuh: memegang basis data, lingkungan, dan rahasia | Shell host, variabel lingkungan, basis data |

#### 7.1.3 Batas kepercayaan

| Label | Batas | Ditegakkan oleh |
|---|---|---|
| B1 | Peramban atau klien CI ke `C-05 web` | TLS yang diterminasi di depan `C-05 web` (tugas operator), batas body nginx, dan header keamanan (`SEC-23`, `SEC-38`) |
| B2 | `C-05 web` ke `C-02 api` | Reverse proxy satu origin (same-origin); autentikasi, pengaman CSRF, RBAC, batas body, dan kontrol admisi di API (`SEC-03` sampai `SEC-11`, `SEC-23`, `SEC-24`) |
| B3 | `C-02 api` dan `C-03 worker` ke `C-01 db` | Kredensial basis data; jaringan `data` bersifat `internal: true` di `deploy/docker-compose.offline.yml` (`SEC-39`) |
| B4 | Lalu lintas pemindaian ke target | Gerbang otorisasi, kebijakan lalu lintas keluar (egress policy), transport terbatas ruang lingkup, proxy keluar, kill switch (`SEC-12` sampai `SEC-22`); firewall host adalah tugas operator (RS-AM §10) |
| B5 | `C-02 api` dan `C-03 worker` ke `C-04 mobsf` | Jaringan internal `mobsf` dan kunci API MobSF (`SEC-39`) |
| B6 | `C-02 api` (dan worker, untuk pemeriksaan pembaruan otomatis dan tinjauan AI atas kode APK) ke layanan eksternal | Pengaman SSRF, kanal Update Server yang hanya memakai https, redaksi sebelum setiap panggilan model (`SEC-27` sampai `SEC-30`) |
| B7 | Vendor ke instalasi | Tanda tangan digital Ed25519 diverifikasi terhadap kunci publik vendor (`SEC-33` sampai `SEC-35`) |

```mermaid
flowchart LR
    subgraph B1Z["Jaringan pengguna"]
        U["Pengguna menurut peran"]
        CI["Pipeline CI (token API)"]
    end
    subgraph HOST["Host RiftScope (compose.yaml root)"]
        WEB["C-05 web (nginx)"]
        API["C-02 api"]
        WRK["C-03 worker dengan proxy keluar per pemindaian"]
        DB[("C-01 db")]
        subgraph MNET["jaringan mobsf (internal)"]
            MOB["C-04 mobsf"]
        end
    end
    T["Target berizin"]
    EXT["IdP, penyedia AI, webhook, Jira atau GitHub, SMTP"]
    US["Update Server (vendor)"]
    FILES["Berkas lisensi dan bundel bertanda tangan"]
    U -- "B1: HTTPS melalui TLS operator" --> WEB
    CI -- "B1" --> WEB
    WEB -- "B2: reverse proxy /api" --> API
    API -- "B3" --> DB
    WRK -- "B3" --> DB
    API -- "B5" --> MOB
    WRK -- "B5" --> MOB
    WRK -- "B4: pemindaian, dibatasi ruang lingkup" --> T
    API -- "B4: uji ulang, uji login, pemeriksaan kepemilikan" --> T
    API -- "B6: pengaman SSRF, redaksi" --> EXT
    API -- "B6: dimulai administrator, https" --> US
    WRK -- "B6: pemeriksaan otomatis, opt-in" --> US
    WRK -- "B6: tinjauan AI atas kode APK" --> EXT
    FILES -- "B7: diverifikasi dengan Ed25519" --> API
```

Diagram ini menunjukkan lima kontainer dari `compose.yaml` root di dalam host, MobSF yang sendirian di jaringan internalnya, serta tujuh batas kepercayaan yang dilintasi lalu lintas menuju pengguna, basis data, MobSF, target berizin, layanan eksternal, Update Server milik vendor, dan berkas bertanda tangan yang diimpor.

Di `deploy/docker-compose.offline.yml` tidak ada worker dan tidak ada MobSF: `C-02 api` menjalankan pemindaian sendiri dan berada di jaringan `edge` dan `data`, sedangkan `C-01 db` hanya dapat dijangkau melalui jaringan internal `data`.

#### 7.1.4 Ancaman

| STRIDE | Ancaman | Aset terdampak | Kontrol | Risiko sisa |
|---|---|---|---|---|
| Spoofing | Penebakan kata sandi atau credential stuffing di `POST /api/auth/login` | Kredensial pengguna | `SEC-01`, `SEC-02` | Penguncian berlaku per akun, bukan per alamat sumber, sehingga penyerang yang mengetahui sebuah alamat email dapat terus membuat akun itu terkunci (15 menit per 10 kegagalan) |
| Spoofing | Cookie sesi yang dipalsukan atau dicuri | Kredensial pengguna | `SEC-03`, `SEC-04`, `SEC-07` | Cookie curian tetap berlaku sampai kedaluwarsa (8 jam) atau sampai versi sesi pengguna berubah; cookie tidak terikat pada satu klien |
| Spoofing | Token API curian dipakai sebagai pemiliknya | Kredensial pengguna | `SEC-10`, `SEC-11` | Token adalah rahasia bearer yang berlaku sampai dicabut atau kedaluwarsa (paling lama 365 hari). Menonaktifkan pemiliknya mencabut token tersebut, dan mengaktifkan kembali pemiliknya tidak membuatnya berlaku lagi |
| Spoofing | Pengambilalihan akun melalui SSO dengan email yang belum diverifikasi, atau proses masuk pertama yang memperoleh hak berlebih | Kredensial pengguna | `SEC-06` | Penautan akun bergantung pada klaim `email_verified` dari penyedia identitas; alur redirect tidak memiliki pengujian otomatis (`OI-25`) |
| Spoofing | Alamat klien palsu tertulis di log audit | Log audit | `SEC-37` | Di belakang proxy kedua yang berada di depan nginx, alamat yang tercatat adalah alamat proxy tersebut (`LIM-14`) |
| Tampering | Pemalsuan permintaan lintas situs (CSRF) atas permintaan yang mengubah status | Catatan otorisasi target, temuan | `SEC-05`, `SEC-03` | Tidak ada yang diketahui selama header khusus diwajibkan |
| Tampering | Lisensi, bundel, atau paket palsu; lisensi yang ditandatangani dengan kunci pengembangan | Akar kepercayaan vendor dan status lisensi, definisi | `SEC-33`, `SEC-34`, `SEC-35` | Build dari kode sumber dapat diubah; image rilis wajib membawa kunci vendor di `api/vendor-keys/` (`LIM-23`) |
| Tampering | Mengubah atau menghapus entri audit | Log audit | `SEC-36` | Akun pemilik skema dapat menghapus trigger dan menghitung ulang rantai yang tidak memakai kunci (`OI-21`, `LIM-15`) |
| Tampering | Mengubah rahasia tersimpan atau pengaturan target di basis data | Rahasia tersimpan | `SEC-32` | Enkripsi terautentikasi mendeteksi perusakan rahasia, tetapi tidak mendeteksi perusakan kolom lain |
| Tampering | Konten berbahaya dalam paket definisi | Konten definisi | `SEC-35`, `SEC-18` | Definisi adalah data; templat Nuclei tetap dijalankan oleh Nuclei dan bergantung pada penyaring templat |
| Tampering | Injeksi skrip atau formula melalui teks temuan di laporan, ekspor, dan deskripsi isu | Temuan, bukti, dan laporan | `SEC-31` | Perender PDF menjalankan Chromium tanpa sandbox-nya (`--no-sandbox`) dan bergantung pada JavaScript yang dinonaktifkan serta pembatalan setiap permintaan selain `data:` |
| Repudiation | Menyangkal persetujuan, pemberian izin, atau perubahan konfigurasi | Log audit | `SEC-36`, `SEC-37`, `SEC-11` | Pemeriksaan definisi otomatis tidak memiliki aktor; entrinya menyebut administrator yang mengaktifkan mode tersebut |
| Information disclosure | Client viewer membaca proyek, temuan, laporan, atau dokumen organisasi lain | Temuan, bukti, dan laporan | `SEC-09`, `SEC-08` | Tidak ada yang diketahui; pembatasan per organisasi gagal secara tertutup (fail closed) |
| Information disclosure | Rahasia yang terekam dalam bukti, atau terkirim ke model AI yang di-hosting pihak lain | Rahasia tersimpan, bukti | `SEC-29`, `SEC-30` | Redaksi berbasis pola dapat melewatkan bentuk rahasia yang belum dikenal; model yang di-hosting hanya dipakai bila dikonfigurasi |
| Information disclosure | Dump basis data mengungkap kredensial | Rahasia tersimpan, kredensial pengguna | `SEC-32`, `SEC-01`, `SEC-10` | Kunci enkripsi diturunkan dari `RS_SECRET_KEY`, yang disimpan dalam penerapan yang sama |
| Information disclosure | Clickjacking, MIME sniffing, atau respons API yang tersimpan di cache | Temuan, bukti, dan laporan | `SEC-38` | Tidak ada pengujian otomatis atas header tersebut (`OI-23`); CSP mengizinkan style inline |
| Denial of service | Body permintaan yang terlalu besar, dikirim sebelum autentikasi | Ketersediaan API | `SEC-23` | Tidak ada yang diketahui |
| Denial of service | Banjir permintaan membuat API macet | Ketersediaan API | `SEC-24` | Permintaan berlebih ditolak dengan `503`; satu proses API memakai satu inti CPU (`LIM-18`) |
| Denial of service | Arsip rekayasa (APK, bundel) atau keluaran dekompiler menghabiskan memori atau disk | Ketersediaan eksekutor | `SEC-25`, `SEC-26` | jadx dan apktool adalah program eksternal yang hanya dibatasi oleh waktu, heap, dan kuota disk |
| Denial of service | Target yang bermusuhan membuat pemindai macet dengan respons yang lambat atau sangat besar | Ketersediaan eksekutor | `SEC-16`, `SEC-17` | Tidak ada yang diketahui |
| Elevation of privilege | Pengguna memindai sistem yang tidak diotorisasi | Kemampuan lalu lintas keluar pemindaian | `SEC-12`, `SEC-13`, `SEC-14`, `SEC-15`, `SEC-16`, `SEC-17` | Pengurungan eksekutor pada lapisan jaringan adalah tugas operator (`LIM-03`) |
| Elevation of privilege | DNS rebinding, alamat privat, atau endpoint metadata cloud yang dijangkau melalui nama yang termasuk ruang lingkup | Jaringan internal | `SEC-15`, `SEC-16`, `SEC-17` | Di belakang proxy HTTP keluar, koneksi tidak dapat disematkan ke alamat yang telah diperiksa (`LIM-13`) |
| Elevation of privilege | Engine eksternal melewati proxy (protokol lain, port lain) | Kemampuan lalu lintas keluar pemindaian | `SEC-17`, `SEC-18` | Di dalam tunnel HTTPS, proxy hanya melihat host dan port (`LIM-02`) |
| Elevation of privilege | Token API atau AI menyetujui pekerjaan | Catatan otorisasi target | `SEC-11`, `SEC-14`, `SEC-30` | Token API penuh milik Admin tetap dapat mengubah konfigurasi (`LIM-20`) |
| Elevation of privilege | Pengujian destruktif tanpa otorisasi | Target | `SEC-19` | Pemeriksaan destruktif masih berupa stub di build ini (`LIM-01`) |
| Elevation of privilege | Server-side request forgery melalui URL webhook, base URL Jira, atau pemeriksaan kepemilikan | Jaringan internal | `SEC-27`, `SEC-13` | `RS_NOTIFY_ALLOW_HTTP` dan `RS_NOTIFY_ALLOW_PRIVATE` melonggarkan pengaman bila diaktifkan |
| Elevation of privilege | MobSF dipakai sebagai jalan keluar dari host | Jaringan internal | `SEC-39` | Platform yang memasang jaringannya sendiri ke setiap layanan memberi MobSF jalur keluar |
| Elevation of privilege | Proses masuk SSO pertama membuat akun dengan akses berlebih | Kredensial pengguna | `SEC-06` | Penyediaan akun otomatis (auto-provisioning) nonaktif secara bawaan; peran bawaannya `Developer` |

**Sumber:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/nginx.conf`, `deploy/README.md` (Network posture, APK deep analysis), `README.md` (Non-negotiable invariants), `api/app/deps.py`, `api/app/routers/auth.py`, `api/app/routers/oidc.py`, `api/app/api_tokens.py`, `api/app/audit.py`, `api/app/crypto.py`, `api/app/scanning/policy.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `api/app/offline/trust.py`, `api/app/outbound.py`

### 7.2 Keamanan autentikasi dan sesi

Setiap permintaan yang terautentikasi dipetakan ke seorang pengguna di `app.deps.get_current_user`. Permintaan yang membawa `Authorization: Bearer rs_…` dinilai hanya berdasarkan token API tersebut; permintaan lain memerlukan cookie sesi yang valid. Pengguna masuk dengan kata sandi atau melalui single sign-on (SSO) OIDC.

#### 7.2.1 Kata sandi dan penguncian akun

- **Hashing.** `app.security` melakukan hashing dengan `PasswordHasher()` dari `argon2-cffi` memakai parameter bawaan pustaka tersebut. `api/uv.lock` mengunci `argon2-cffi` pada versi 25.1.0. Menurut dokumentasi pustaka itu, nilai bawaannya adalah Argon2id, time cost 3, memori 65.536 KiB, paralelisme 4, salt acak 16 byte, dan hash 32 byte (profil memori rendah RFC 9106). Kode RiftScope tidak menetapkan nilai-nilai ini dan tidak melakukan hashing ulang bila nilainya berubah (`OI-22`).
- **Waktu respons.** Untuk akun yang tidak dikenal, `verify_password` tetap memverifikasi terhadap hash tiruan yang tetap, dan kata sandi akun yang terkunci tetap diverifikasi, sehingga waktu respons tidak mengungkap apakah sebuah akun ada atau sedang terkunci.
- **Kebijakan.** Kata sandi baru harus terdiri atas 12 sampai 1.024 karakter (`MIN_PASSWORD_LENGTH`; skema `PasswordChangeIn` dan `UserCreateIn`). Kata sandi saat masuk diterima pada panjang 1 sampai 1.024 karakter. Administrator awal hasil seeding (`app.seed`) menolak kata sandi yang diawali `change-me` atau yang lebih pendek dari 12 karakter.
- **Penolakan seragam.** `POST /api/auth/login` menjawab setiap penolakan (alamat tidak dikenal, kata sandi salah, akun dinonaktifkan, akun terkunci) dengan `401` yang sama dan pesan `Invalid email or password`.
- **Penguncian akun.** Sebanyak `RS_MAX_FAILED_LOGINS` (bawaan 10) kegagalan berturut-turut mengunci akun selama `RS_LOCKOUT_MINUTES` (bawaan 15) menit. Penghitungannya berupa satu `UPDATE` SQL yang dihitung di dalam basis data, sehingga setiap tebakan paralel ikut terhitung. Saat ambang tercapai, penghitung diatur ulang dan `locked_until` diisi. Kata sandi yang benar hanya mengosongkan penghitung bila akun masih belum terkunci pada saat itu.
- **Penggantian kata sandi.** `POST /api/auth/password` mewajibkan kata sandi saat ini. Tebakan yang salah ikut dihitung untuk penguncian yang sama; selama akun terkunci, rute ini menjawab `429` dengan `Too many wrong attempts. Try again later.` Rute ini khusus manusia (`SEC-11`) karena jawabannya berupa sesi.
- **Menonaktifkan kata sandi.** Dengan `RS_PASSWORD_LOGIN_ENABLED=false`, rute login menjawab `403` dengan `Password login is disabled`. Token API tetap berfungsi.
- **Audit.** Kegagalan dicatat sebagai `auth.login_failed` dan penguncian sebagai `auth.lockout` (detail: email dan apakah percobaan itu berupa proses masuk atau penggantian kata sandi). Kata sandi tidak pernah dicatat.

#### 7.2.2 Sesi

- **Token.** Sesi adalah JWT yang ditandatangani dengan HMAC-SHA256 (`HS256`) memakai `RS_SECRET_KEY`. Klaimnya adalah `sub` (id pengguna), `ver` (`session_version` milik pengguna), `iat`, dan `exp`. Dekode hanya menerima `HS256`.
- **Masa berlaku.** `RS_SESSION_TTL_MINUTES` (bawaan 480, yaitu 8 jam), dihitung sejak diterbitkan. Tidak ada perpanjangan. Sesi diterbitkan saat masuk dengan kata sandi, saat penggantian kata sandi, dan di akhir callback SSO.
- **Cookie.** Nama `rs_session` (`RS_SESSION_COOKIE`), `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age` sama dengan masa berlaku. `Secure` dipasang bila `RS_COOKIE_SECURE=true`, atau bila `RS_COOKIE_SECURE` tidak diatur dan `RS_PUBLIC_URL` diawali `https://`.
- **Pemeriksaan per permintaan.** Tanda tangan dan masa berlaku harus lolos verifikasi, pengguna harus ada dan aktif, serta `ver` pada token harus sama dengan `session_version` pengguna saat ini; jika tidak, jawabannya `401` (`Not authenticated` atau `Session is no longer valid`).
- **Pencabutan.** Tidak ada catatan per sesi. Menaikkan `users.session_version` mencabut semua sesi pengguna tersebut yang masih berlaku. Hal ini terjadi saat keluar (hanya token yang masih berlaku yang dapat melakukannya, dan pengguna dikeluarkan dari semua perangkat), saat penggantian kata sandi (sesi saat ini lalu diterbitkan ulang), dan saat peran, organisasi, atau status aktif berubah (`app.routers.users`).
- **Perjalanan bolak-balik SSO.** Selama redirect OIDC, `SessionMiddleware` milik Starlette menyimpan state, nonce, dan PKCE verifier dalam cookie bernama `rs_oidc` yang ditandatangani dengan `RS_SECRET_KEY`, dengan usia maksimum 600 detik, `SameSite=Lax`, dan `Secure` menurut aturan yang sama dengan cookie sesi.

#### 7.2.3 Pemalsuan permintaan lintas situs

Middleware `csrf_and_headers` di `app.main` menolak setiap permintaan yang metodenya bukan `GET`, `HEAD`, atau `OPTIONS`, kecuali permintaan itu membawa header `X-RiftScope-CSRF: 1`. Penolakannya berupa `403` dengan `Missing CSRF header`. Formulir lintas situs tidak dapat memasang header khusus, dan skrip lintas origin yang memasangnya memerlukan preflight CORS, yang hanya berhasil untuk origin di `RS_CORS_ORIGINS`. Aplikasi web mengirim header tersebut pada setiap permintaan yang mengubah data (`web/src/lib/api.ts`). Permintaan yang diautentikasi dengan token API dan tidak membawa cookie sesi dikecualikan, karena tidak memiliki kredensial bawaan peramban (ambient credential) yang dapat dimanfaatkan halaman asing. `SameSite=Lax` pada cookie sesi menjadi lapisan kedua.

#### 7.2.4 Single sign-on OIDC

- **Pengaktifan.** SSO aktif bila `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID`, dan `RS_OIDC_CLIENT_SECRET` semuanya diatur. Klien Starlette dari Authlib membaca metadata penyedia dari `<issuer>/.well-known/openid-configuration` dan meminta scope di `RS_OIDC_SCOPES` (bawaan `openid email profile`).
- **Alur.** `GET /api/auth/oidc/login` mengarahkan pengguna ke penyedia dengan `redirect_uri` `<RS_PUBLIC_URL>/api/auth/oidc/callback`, memakai alur authorization code dengan PKCE (`code_challenge_method` `S256`). Authlib menyimpan state, nonce, dan PKCE verifier dalam cookie `rs_oidc` di antara kedua permintaan, lalu memakainya saat `GET /api/auth/oidc/callback` menukar kode (`authorize_access_token`); RiftScope kemudian membaca klaim yang dikembalikan Authlib sebagai `userinfo`. Setiap `OAuthError` diarahkan ke `/login?error=sso_failed`.
- **Pemetaan akun** (`resolve_sso_user`). Pengguna dicari berdasarkan issuer dan subject. Bila tidak ditemukan, akun yang sudah ada ditautkan berdasarkan email hanya jika klaim `email_verified` bernilai `true` dan akun tersebut belum memiliki subject lain (`user.sso_link` diaudit). Bila tetap tidak ditemukan, akun baru hanya dibuat jika `RS_OIDC_AUTO_PROVISION=true`, token memuat email yang terverifikasi, lisensi mencakup penyediaan akun SSO, masih ada seat yang kosong, dan peran bawaan (`RS_OIDC_DEFAULT_ROLE`, bawaan `Developer`) bukan `ClientViewer`. SSO tidak pernah mengubah peran akun yang sudah ada.
- **Penolakan** diarahkan ke `/login?error=<code>` dengan salah satu kode `sso_invalid_token`, `sso_email_unverified`, `sso_account_conflict`, `sso_not_provisioned`, `sso_seat_limit`, atau `account_disabled`.

#### 7.2.5 Token API

- **Format.** `rs_` diikuti 43 karakter yang aman untuk URL dari `secrets.token_urlsafe(32)` (256 bit). Token ditampilkan sekali, saat dibuat. Basis data menyimpan hash SHA-256-nya dan prefiks tampilan sepanjang 11 karakter.
- **Keberlakuan.** Kedaluwarsa bawaan 90 hari, paling lama 365 hari; paling banyak 25 token aktif per pengguna. Token berhenti berfungsi bila dicabut, bila kedaluwarsa, atau selama penggunanya tidak aktif. Token tidak berhenti berfungsi bila proses masuk dengan kata sandi dinonaktifkan, bila kata sandi pengguna berubah, atau bila akun terkunci.
- **Pencabutan bersama akun.** Perubahan status aktif pengguna mencabut setiap token miliknya yang masih berfungsi (`app.api_tokens.revoke_all`, dipanggil oleh `app.routers.users.update_user` dalam transaksi yang sama): menonaktifkan akun mencabut token tersebut, dan mengaktifkannya mencabut setiap token yang masih dimiliki akun yang dinonaktifkan oleh build sebelum `4a246de`. Dengan demikian, token tidak pernah berfungsi lagi setelah penggunanya dinonaktifkan. Token yang sudah kedaluwarsa tidak dicabut dan tetap berstatus `expired`. Setiap pencabutan diaudit sebagai `api_token.revoke` dengan `reason` (§7.6.1).
- **Penggunaan.** Token yang disodorkan dengan panjang lebih dari 200 karakter ditolak. Permintaan yang menyodorkan token dinilai hanya berdasarkan token itu: token yang tidak sah tetap ditolak walaupun ada cookie sesi yang valid. Token bertindak dengan peran pengguna saat ini. Token baca-saja hanya boleh membuat permintaan `GET`, `HEAD`, dan `OPTIONS` (selain itu `403`). Penggunaan terakhir dicatat paling sering sekali per menit.
- Hal yang tidak boleh dilakukan token dijelaskan di §7.3.4.

#### 7.2.6 Pemeriksaan saat mulai untuk kunci penandatanganan

`create_app` menolak untuk mulai bila `Settings.secret_key_problem` melaporkan masalah. Kunci yang diawali `change-me` ditolak di semua lingkungan. Di luar pengembangan, kunci tidak boleh diawali `dev-` dan panjangnya minimal 32 karakter. Pengembangan berarti `RS_ENV` bernilai salah satu dari `development`, `dev`, `local`, `test`, `testing`, atau `ci`; nilai lain mana pun mendapat pemeriksaan produksi. Worker menerapkan pemeriksaan yang sama sebelum mulai (`app.worker.main`). `compose.yaml` root memakai `development` sebagai nilai bawaan `RS_ENV`; berkas compose luring dan Coolify mengatur `production` (`LIM-24`).

**Sumber:** `api/app/security.py` (`hash_password`, `verify_password`, `create_session_token`, `decode_session_token`), `api/app/sessions.py` (`issue_session`), `api/app/deps.py` (`get_current_user`), `api/app/routers/auth.py` (`login`, `logout`, `change_password`, `_record_failed_login`), `api/app/routers/oidc.py` (`_oauth`, `resolve_sso_user`, `oidc_callback`), `api/app/main.py` (`csrf_and_headers`, `SessionMiddleware`), `api/app/api_tokens.py` (`authenticate`, `revoke_all`), `api/app/routers/users.py` (`update_user`), `api/app/config.py` (`Settings`, `secret_key_problem`), `api/app/schemas.py` (`LoginIn`, `PasswordChangeIn`, `UserCreateIn`), `api/app/seed.py`, `api/app/worker.py`, `api/uv.lock`, `web/src/lib/api.ts`, `compose.yaml`

### 7.3 Model otorisasi

#### 7.3.1 Peran dan izin

Peran bersifat kasar; izinlah yang diperiksa oleh kode. `app.rbac` mendefinisikan lima peran (`Admin`, `Lead`, `Tester`, `Developer`, `ClientViewer`) dan 19 izin (`Permission`), serta memetakan setiap peran ke himpunan tetap di `ROLE_PERMISSIONS`. `Admin` memegang semua izin; `Lead` memegang 15, `Tester` 8, `Developer` 6, dan `ClientViewer` 3 (`projects:read`, `findings:read`, `reports:read`). `users:manage`, `orgs:manage`, `projects:delete`, dan `system:manage` hanya dimiliki `Admin`. Matriks peran-izin yang lengkap dipelihara di RS-AM §6 (matriks di §6.1) dan tidak diulang di sini.

#### 7.3.2 Titik penegakan

- **Sisi server.** Setiap rute yang dilindungi mendeklarasikan izin yang dibutuhkannya melalui dependency FastAPI `app.deps.require(permission)`, biasanya sebagai alias bertipe seperti `Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]`. Dependency tersebut terlebih dahulu melakukan autentikasi (`get_current_user`, §7.2), lalu menjawab `403` dengan `Missing permission: <permission>` bila peran tidak memiliki izin itu. Bila izin bergantung pada isi permintaan, rute memanggil `rbac.has_permission` sendiri (misalnya izin penerapan sebuah agen AI di `app.routers.ai`, jenis unggahan di `app.routers.uploads`, dan penyetuju jadwal di `app.scanning.schedules`). Setiap keputusan membaca satu matriks yang sama di `app.rbac`.
- **Cermin di frontend.** `GET /api/auth/me` mengembalikan `permissions` milik pengguna yang sedang masuk, yang dihitung dari matriks yang sama (`app.serializers.me_out` memanggil `rbac.permissions_for`). `useAuth().can()`, `ProtectedRoute`, dan field `permission` pada entri navigasi (`web/src/lib/nav.ts`) di aplikasi web menyembunyikan halaman dan kontrol yang tidak dapat dipakai pengguna. Cermin ini hanya-baca dan tidak pernah menjadi otoritas: kontrol tersembunyi yang tetap dipanggil akan ditolak oleh API.
- **Lapisan lisensi.** Rute yang memulai pekerjaan berbatas lisensi juga mendeklarasikan `app.entitlements.require_feature(...)`. Pemeriksaan ini berjalan setelah autentikasi, sehingga pemanggil anonim tidak mengetahui apa pun tentang lisensi. Status lisensi tidak pernah membatasi gerbang otorisasi, kill switch, kontrol keselamatan lain, atau proses masuk (`DEC-13`).

#### 7.3.3 Pembatasan per organisasi

`app.scoping` menambahkan pembatasan tingkat baris di atas RBAC. Pengguna dianggap terbatas bila ia disematkan ke sebuah organisasi (`users.organization_id`) atau memegang `ClientViewer`. Pengguna terbatas hanya melihat proyek organisasinya; `ClientViewer` tanpa organisasi tidak melihat apa pun (fail closed). Peran staf tanpa organisasi melihat semua organisasi. `get_project_or_404` dan `get_target_or_404` menjawab `404`, bukan `403`, untuk objek yang tidak boleh dilihat pengguna, sehingga keberadaannya tidak terungkap. Penyediaan akun otomatis SSO tidak pernah membuat `ClientViewer` (§7.2.4), dan memindahkan pengguna ke organisasi lain mencabut sesi-sesinya (§7.2.2).

#### 7.3.4 Token API: hal yang tidak dapat dilakukan

- **Menyetujui atau memberi izin.** `app.deps.require_human` (dipakai sebagai `dependencies=[HumanOnly]`) menolak setiap permintaan yang diautentikasi dengan token API dengan `403` dan `This action needs a signed-in person: API tokens cannot approve or grant`. Pemeriksaan ini menjaga 19 rute: menyetujui atau menolak pemindaian, menyetujui surat kepemilikan (per target dan per proyek), menyetujui, menolak, atau mempromosikan usulan AI, menerima risiko, memberi izin pengujian destruktif, melanjutkan setelah kill switch, membuat, mengubah, dan menghapus pengguna, membuat token API, menyetujui atau menjalankan jadwal, menyetujui fungsi sebuah spesifikasi, mengganti kata sandi sendiri, dan menghapus proyek. `tests/test_api_tokens.py` mengunci himpunan persis ini; tinjauan 12 November menyebut jumlah yang lebih lama (OI-53).
- **Menghentikan boleh, melanjutkan tidak.** `POST /api/system/kill-switch` memerlukan `scans:run` dan menerima token, sehingga pipeline dapat menghentikan pemindaian; `POST /api/system/resume` khusus manusia.
- **Menulis dengan token baca-saja.** Ditolak berdasarkan metode HTTP (§7.2.5).
- **Menyembunyikan jejak.** Setiap entri audit yang ditulis saat permintaan diautentikasi dengan token membawa `via_token` berisi prefiks tampilan token tersebut (`app.audit.record`).
- Token penuh (bukan baca-saja) milik `Admin` tetap dapat mengubah konfigurasi yang bukan persetujuan atau pemberian izin (`LIM-20`).

#### 7.3.5 Otorisasi tindakan terhadap target

Otorisasi target adalah lapisan otorisasi kedua yang berlaku untuk setiap peran, termasuk `Admin`. Alur runtime-nya ada di §4.2 dan §4.3.

- **Gerbang.** `app.gate.evaluate_target` adalah satu-satunya titik keputusan. Target dapat ditindaklanjuti hanya bila berstatus `ready`, kepemilikannya `verified`, proyeknya `active` dengan RoE bertanda tangan yang tersimpan, dan waktu saat ini berada di dalam jendela otorisasi proyek. Target aplikasi seluler tidak pernah dapat ditindaklanjuti. `assert_actionable` dipanggil saat pemindaian direncanakan dan disetujui, saat dispatcher memulainya, pada setiap polling eksekutor selama pemindaian berjalan (`app.scanning.dispatch.enforce_gate`, yang mengakhiri pemindaian berjalan yang otorisasinya ditarik), serta sebelum uji ulang, uji login, eksekusi terjadwal, dan rencana yang disusun AI.
- **Constraint basis data.** Skema basis data mendukung gerbang: `ck_target_ready_verified` (target hanya `ready` bila `verified`), `ck_target_verified_evidence` (target terverifikasi mencatat kapan dan bagaimana), `ck_project_active_has_roe` (proyek aktif memiliki dokumen RoE), `ck_project_window_order`, dan `ck_project_destructive_requires_roe`.
- **Verifikasi kepemilikan** (`app.verification`, `targets:verify`, dipegang oleh `Admin` dan `Lead`). Berupa record DNS TXT di `_riftscope.<hostname>`, berkas token di `/.well-known/riftscope-challenge.txt`, atau surat otorisasi bertanda tangan yang disetujui orang kedua (pengunggah tidak dapat menyetujui suratnya sendiri). Pemeriksaan HTTP hanya terhubung ke alamat publik yang telah diperiksa, tidak mengikuti redirect, dan membatasi jumlah data yang dibaca (`SEC-13`).
- **Persetujuan pemindaian.** Pemindaian yang telah direncanakan menunggu dalam status `awaiting_approval` sampai seseorang menyetujuinya (khusus manusia). Kebijakan `second_approver` pada konfigurasi pemindaian (`off` secara bawaan, `destructive`, atau `always`) dapat mewajibkan penyetuju yang berbeda dari pengaju. Persetujuan yang lebih lama dari `RS_SCAN_APPROVAL_MAX_AGE_HOURS` (bawaan 24) tidak dimulai; pemindaian diblokir dan harus direncanakan ulang.
- **Pengujian destruktif** memerlukan dua kunci: izin destruktif proyek (`projects:manage`, khusus manusia, fitur berlisensi `scan.destructive`, ditolak untuk proyek yang sudah ditutup atau RoE bertanda tangan yang belum lengkap) dan opt-in dari pemindaian itu sendiri. Izin tersebut diperiksa lagi saat persetujuan dan saat mulai; pemindaian yang sedang berjalan mempertahankan izin yang dimilikinya saat mulai. Selama kedua kunci belum lengkap, transport pemindaian dan proxy keluar hanya mengizinkan `GET`, `HEAD`, dan `OPTIONS` (`SEC-19`).

**Sumber:** `api/app/rbac.py` (`ROLE_PERMISSIONS`), `api/app/deps.py` (`require`, `require_human`, `HumanOnly`), `api/app/routers/ai.py`, `api/app/routers/uploads.py`, `api/app/serializers.py` (`me_out`), `api/app/entitlements.py` (`require_feature`), `api/app/scoping.py`, `api/app/gate.py`, `api/app/models.py` (constraint `Project`, `Target`), `api/app/verification.py`, `api/app/routers/scans.py` (`approve_scan`), `api/app/routers/projects.py` (`authorize_destructive`), `api/app/routers/system.py` (`engage_kill_switch`, `resume_scanning`), `api/app/scanning/dispatch.py` (`_start_refusal`, `enforce_gate`), `api/app/scanning/settings.py` (`needs_second_approver`), `api/tests/test_api_tokens.py` (`HUMAN_ONLY`), `docs/review-2026-11-12.md` (§2), `web/src/routes/ProtectedRoute.tsx`, `web/src/lib/nav.ts`

### 7.4 Penanganan input dan batas permintaan

#### 7.4.1 Ukuran permintaan

Dua lapisan membatasi apa yang boleh dibawa sebuah permintaan. nginx (`C-05 web`) membatasi body per location. Di dalam API, `app.body_limit.BodyLimitMiddleware` adalah middleware terluar: middleware ini menjawab `413` tanpa membaca permintaan yang `Content-Length`-nya melebihi batas rutenya, dan memotong body yang terus bertambah melewati batas saat dialirkan. Batas di API tetap berlaku bila API dijangkau tanpa melalui nginx.

| Rute | `client_max_body_size` nginx | Batas API (`app.body_limit`) |
|---|---|---|
| Rute `/api/` lainnya (JSON) | 2 MB | 2 MB (`DEFAULT_LIMIT`) |
| `/api/uploads/<id>` (satu potongan unggahan bertahap) | 8 MB | 8 MB + 64 KB (`staging.MAX_CHUNK_BYTES`) |
| `/api/projects/<id>/apk`, `/api/targets/<id>/apk` | 512 MB | `RS_APK_MAX_MB` (bawaan 200, paling besar 500) + 1 MB |
| `/api/system/nuclei-templates` | 512 MB | 300 MB + 1 MB |
| `/api/system/bundles` | 512 MB | 2.048 MB + 1 MB (melalui nginx, bundel di atas 512 MB dikirim dalam potongan) |
| RoE dan surat kepemilikan (`/api/projects/<id>/roe`, `.../verify/letter`, `/api/targets/<id>/verify/letter`) | 20 MB | 15 MB + 1 MB |
| Spesifikasi API (`/api/targets/<id>/specs`, `.../specs/text`) | 20 MB | 16 MB + 1 MB |
| `/api/system/scan-config/import`, `/api/system/scan-wordlists/bulk`, `/api/projects/<id>/targets/bulk` | 20 MB | 8 MB |

Skema membatasi panjang string bila perlu (misalnya kata sandi pada 1.024 karakter). Nilai yang tidak dapat disimpan basis data, seperti karakter NUL, dijawab `422`, bukan `500` (`app.main`, handler untuk `DataError`).

#### 7.4.2 Konkurensi

`app.admission.AdmissionMiddleware` mengizinkan paling banyak `RS_MAX_CONCURRENT_REQUESTS` (bawaan 16, rentang 1–32) permintaan masuk ke aplikasi pada saat yang sama. Permintaan lain menunggu dengan urutan siapa datang lebih dulu, tanpa memegang thread maupun koneksi basis data. Permintaan yang sudah menunggu selama `RS_REQUEST_QUEUE_SECONDS` (bawaan 10) dijawab `503` dengan `Retry-After: 2` dan `The server is busy. Try again in a moment.` Paling banyak 20 permintaan per slot yang diizinkan boleh menunggu (320 secara bawaan); di luar itu, permintaan langsung ditolak. `/api/health` melewati antrean. API tidak mau mulai bila batas tersebut tidak lebih kecil dari `RS_DB_POOL_SIZE` + `RS_DB_MAX_OVERFLOW` (`Settings.capacity_problem`). Dampaknya pada kapasitas dijelaskan di §8.1 dan §8.2.

#### 7.4.3 Unggahan dan berkas berbahaya

- **Dokumen** (RoE, surat kepemilikan; `app.documents.store_upload`). Tipe konten yang dideklarasikan harus `application/pdf`, `image/png`, `image/jpeg`, atau `text/plain` (selain itu `415`); berkas kosong ditolak; paling besar 15 MB. Berkas disimpan di basis data beserta SHA-256-nya. Unduhan disajikan sebagai `attachment` dengan `Content-Disposition` yang telah disanitasi (cadangan ASCII ditambah `filename*` RFC 5987), sehingga nama berkas rekayasa tidak dapat menambahkan header. Isi berkas itu sendiri tidak diperiksa (`OI-33`, `LIM-26`).
- **Unggahan bertahap** (`app.staging`, `app.routers.uploads`). Berkas besar dikirim dalam potongan paling besar 8 MB (aplikasi web mengirim 4 MB). Unggahan menjadi milik pengguna yang memulainya, harus menerima setiap potongan pada offset tempat unggahan itu berakhir, tidak boleh melebihi ukuran yang dideklarasikannya, dan dihapus setelah satu jam tanpa aktivitas. Seorang pengguna memegang paling banyak tiga unggahan yang belum selesai. Setiap jenis berkas memiliki batas ukuran dan izinnya sendiri (`app.uploads.KINDS`: APK dengan `scans:run`, templat Nuclei dan bundel dengan `system:manage`), dan fitur lisensi yang dibutuhkannya diperiksa saat unggahan dimulai. Potongan disimpan di `riftscope-uploads` di bawah direktori sementara sistem, yang dibuat dengan mode `0700`; memulai unggahan keempat yang belum selesai akan membuang unggahan yang paling lama.
- **Analisis APK** (`app.apk.container`). APK diperlakukan sebagai arsip ZIP yang berbahaya: tidak ada yang diekstrak ke disk dan tidak ada ukuran terdeklarasi yang dipercaya. Batas per analisis: 100.000 entri, 96 MB per entri setelah didekompresi, total 1.024 MB setelah didekompresi, manifes 4 MB, 100 berkas DEX, dan 120 detik (`RS_APK_ANALYSIS_SECONDS`). Pemeriksaan yang dihentikan oleh suatu batas dilaporkan sebagai tidak lengkap, bukan bersih. Satu proses API menjalankan paling banyak dua analisis sekaligus dan menjawab analisis ketiga dengan `429`.
- **Dekompiler** (`app.apk.decompile`). jadx dan apktool berjalan dengan batas waktu (`RS_APK_DECOMPILE_SECONDS`, 900), batas heap (`RS_APK_DECOMPILE_MEMORY_MB`, 2048), dan kuota disk untuk keluarannya (`RS_APK_DECOMPILE_DISK_MB`, 4096).
- **Bundel** (`app.offline.bundle`). Manifes dan tanda tangannya harus berada paling awal di dalam arsip dan dibaca dengan batas kecil (1 MB dan 4.096 byte). Tidak ada hal lain yang dibaca sebelum tanda tangan lolos verifikasi. Pembaca kemudian dibatasi pada ukuran konten yang dideklarasikan manifes bertanda tangan, sehingga bom gzip dan arsip yang diberi bantalan dapat dihentikan; hanya berkas yang tercantum yang diekstrak, masing-masing diperiksa ukuran dan SHA-256-nya, tanpa segmen path `..`, kosong, atau `.`, dan tanpa berkas bernama `_manifest.json`; paling banyak 10.000 entri (`SEC-35`).
- **Lisensi.** Lisensi yang lebih besar dari 64 KiB ditolak sebelum diurai (`app.offline.license.MAX_LICENSE_BYTES`).

#### 7.4.4 Data dari target

Respons dari target tidak dipercaya. Transport terbatas ruang lingkup (`app.scanning.transport`) membatasi setiap body respons (64 KiB, atau 2 MiB bila sebuah pemeriksaan membaca keseluruhan skrip), menerapkan timeout soket (bawaan 8 detik) dan batas waktu nyata per permintaan (empat kali timeout, minimal 5 detik), serta membatasi dekompresi selama dekompresi berlangsung. Proxy keluar menolak body permintaan di atas 8 MiB, lebih dari 200 baris header, dan baris header di atas 64 KiB, serta menutup pertukaran yang diam selama 120 detik. Bukti diredaksi sebelum disimpan (`SEC-29`). Teks dari target dan temuan yang sampai ke model AI dipagari di dalam pembatas nonce per panggilan dan dinyatakan sebagai data tidak tepercaya di pembuka sistem (system preamble) (`app.ai.prompts`, `SEC-30`). Pola redaksi ditulis agar berjalan dalam waktu linear pada input yang berbahaya (`app.redaction`).

#### 7.4.5 Pengodean keluaran

Pengodean keluaran adalah kontrol `SEC-31`. Laporan HTML meng-escape teks yang berasal dari temuan. Perender PDF (`app/reporting/html_to_pdf.cjs`) memuat laporan ke Chromium dengan JavaScript dinonaktifkan, dalam konteks peramban luring, dan membatalkan setiap permintaan yang bukan URL `data:`, sehingga laporan tidak dapat mengambil apa pun. Ekspor CSV dan spreadsheet menetralkan nilai yang akan dibaca spreadsheet sebagai formula (`app.reporting.textsafe.defuse_formula`) dan membuang karakter kontrol. Bukti yang ditempatkan dalam deskripsi pelacak isu tidak dapat keluar dari blok kodenya.

#### 7.4.6 Permintaan keluar dan SSRF

Permintaan ke URL yang diketik administrator (webhook notifikasi, base URL Jira) melewati `app.outbound`. URL harus memakai `https` (kecuali `RS_NOTIFY_ALLOW_HTTP=true`) dan tidak boleh memuat nama pengguna atau kata sandi. Host di-resolve dan setiap alamatnya harus publik: alamat privat, loopback, link-local, reserved, multicast, unspecified, shared (100.64.0.0/10), dan metadata cloud ditolak (kecuali `RS_NOTIFY_ALLOW_PRIVATE=true`); alamat IPv6 yang memetakan IPv4 dinilai dalam bentuk IPv4-nya. Koneksi kemudian diarahkan tepat ke alamat yang telah diperiksa (`transport.pinned_send`), sehingga jawaban DNS kedua tidak dapat menggantinya dengan alamat internal, dan redirect tidak pernah diikuti. Pengaman ini berjalan saat kanal atau koneksi disimpan dan lagi pada setiap pengiriman. Kanal Update Server terpisah (`SEC-28`): `RS_UPDATE_SERVER_URL` harus `https://` di luar pengembangan, redirect tidak diikuti, dan tidak ada panggilan yang dilakukan bila `RS_AIR_GAPPED=true`. Lalu lintas pemindaian diatur oleh kebijakan lalu lintas keluar, bukan oleh pengaman ini (§7.7).

**Sumber:** `deploy/nginx.conf`, `web/nginx.conf`, `api/app/body_limit.py`, `api/app/admission.py`, `api/app/config.py` (`capacity_problem`), `api/app/main.py`, `api/app/documents.py`, `api/app/staging.py`, `api/app/uploads.py`, `api/app/routers/uploads.py`, `api/app/routers/apk.py` (`MAX_CONCURRENT`), `api/app/apk/container.py` (`Limits`), `api/app/apk/decompile.py`, `api/app/offline/bundle.py`, `api/app/offline/license.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/redaction.py`, `api/app/ai/prompts.py`, `api/app/reporting/html_to_pdf.cjs`, `api/app/reporting/textsafe.py`, `api/app/outbound.py`, `api/app/offline/online.py` (`problem`, `_client`)

### 7.5 Kriptografi dan manajemen kunci

#### 7.5.1 Inventaris

| Tujuan | Mekanisme | Materi kunci | Kode |
|---|---|---|---|
| Token sesi | JWT, HMAC-SHA256 (hanya `HS256`) | `RS_SECRET_KEY` | `app.security` |
| Cookie perjalanan bolak-balik OIDC `rs_oidc` | Cookie bertanda tangan dari `SessionMiddleware` Starlette | `RS_SECRET_KEY` | `app.main` |
| Rahasia tersimpan (kredensial target, rahasia webhook, token pelacak, token instans Update Server) | Fernet (AES-128-CBC dengan HMAC-SHA256, token berversi) | Kunci 32 byte yang diturunkan dari `RS_SECRET_KEY` dengan HKDF-SHA256, tanpa salt, `info` = `riftscope.target-auth.v1` | `app.crypto` |
| Kata sandi | Argon2id dengan salt acak per hash (nilai bawaan pustaka, §7.2.1) | tidak ada | `app.security` |
| Token API | SHA-256 dari token acak 256 bit | tidak ada | `app.api_tokens` |
| Lisensi, kunci lisensi (`RSK1-…`), dan kunci aktivasi | Tanda tangan Ed25519 atas byte payload yang persis sama | Kunci publik vendor (hanya verifikasi) | `app.offline.license`, `app.offline.licensekey`, `app.offline.signing` |
| Bundel konten v1 dan v2, paket definisi | Tanda tangan Ed25519 atas manifes kanonis; SHA-256 dari setiap berkas yang tercantum | Kunci publik vendor (hanya verifikasi) | `app.offline.bundle`, `app.offline.package`, `app.offline.packages` |
| Log audit | Rantai hash SHA-256, tanpa kunci | tidak ada | `app.audit` |
| Dokumen yang diunggah | Digest SHA-256 yang disimpan di samping berkas | tidak ada | `app.documents` |
| Pengiriman webhook | `X-RiftScope-Signature: sha256=<HMAC-SHA256 of the body>` bila kanal memiliki rahasia | Rahasia kanal (disimpan terenkripsi) | `app.notify` |
| Tantangan kepemilikan | `riftscope-site-verification=` diikuti `secrets.token_urlsafe(24)` | tidak ada | `app.verification` |

Layanan yang berjalan tidak pernah menandatangani. Kunci privat Ed25519 milik vendor menandatangani lisensi dan bundel di sisi vendor (lihat US-TSD §7, repositori `UpdateServer`, `docs/tsd/TSD.en.md`); instalasi RiftScope hanya memegang kunci publik. Fungsi penandatanganan dalam basis kode (`license.issue`, `bundle.pack`, serta kelas `LocalSigner` dan `KmsSigner` di `app.offline.signing`) hanya dipanggil oleh alat baris perintah sisi vendor `api/tools/riftlicense.py` dan `api/tools/riftbundle.py`, tidak oleh rute mana pun. Satu-satunya kunci privat vendor di repositori adalah kunci pengembangan (§7.5.5).

#### 7.5.2 `RS_SECRET_KEY` dan kunci turunannya

Satu rahasia menandatangani sesi, menandatangani cookie perjalanan bolak-balik OIDC, dan menjadi dasar penurunan kunci enkripsi untuk rahasia tersimpan. Rahasia ini diperiksa saat mulai (§7.2.6). API dan worker harus memakai rahasia yang sama, karena worker mendekripsi kredensial target saat login ke target. Akibat merotasinya:

- setiap sesi dan setiap perjalanan bolak-balik SSO yang belum selesai menjadi tidak berlaku;
- setiap rahasia tersimpan tidak dapat didekripsi lagi (`app.crypto.SecretDecryptError`). Login ke target kemudian gagal karena dianggap salah konfigurasi, pengiriman notifikasi dan pelacak gagal, dan instalasi mendaftar lagi ke Update Server seperti instans baru. Tidak ada alat enkripsi ulang (`LIM-12`).

#### 7.5.3 Enkripsi rahasia tersimpan

`app.crypto.encrypt_json` menyerialisasi field rahasia sebagai JSON ringkas dan mengenkripsinya dengan Fernet; `decrypt_json` membalikkannya. Fernet mengautentikasi ciphertext, sehingga nilai yang dirusak atau terpotong gagal secara tertutup. Rahasia dienkripsi sebelum sampai ke basis data dan tidak pernah dikembalikan oleh API (rute target, notifikasi, dan pelacak hanya melaporkan apakah rahasia telah diatur). Kredensial target hanya didekripsi di proses yang melakukan login (`app.target_auth`). Kunci turunan yang sama melindungi keempat jenis rahasia, walaupun label `info`-nya hanya menyebut autentikasi target.

#### 7.5.4 Tanda tangan digital vendor

- **Lisensi.** `app.offline.license.verify` mengurai pembungkus JSON yang berisi `payload` (string) dan `signature` (base64), lalu memverifikasi tanda tangan Ed25519 atas byte UTF-8 dari `payload` dengan `Ed25519PublicKey.verify` dari pustaka `cryptography`. Fungsi ini menolak berkas di atas 64 KiB, pembungkus yang cacat, dan field payload di luar batasnya. Lisensi yang terikat ke instalasi lain (`instance`, berbentuk `rsi_` diikuti 32 karakter heksadesimal) tidak berlaku di sini. Kedaluwarsa dinilai terhadap tanggal yang lebih akhir antara jam dinding dan tanggal terakhir yang pernah diamati instalasi (`system_state.clock_high_water`), sehingga memundurkan jam tidak menghidupkan kembali lisensi. Lisensi yang lebih lama tidak dapat menggantikan lisensi yang lebih baru. Lisensi yang kedaluwarsa tetap berfungsi selama `grace_days` (bawaan 14); setelah itu instalasi berjalan sebagai Community. Format pada tingkat field ada di US-TSD §6; apa yang diterima dan ditolak RiftScope ada di §6.3.
- **Kunci lisensi dan kunci aktivasi.** Kunci `RSK1-…` membawa byte payload dan tanda tangan yang sama dengan berkas lisensi, dikemas sebagai Crockford base32 dengan CRC-32, dan diverifikasi persis seperti berkas tersebut. Kunci aktivasi adalah lisensi yang ditandatangani ulang oleh vendor dengan `instance` diisi instalasi ini. Permintaan aktivasi (`RSR1-…`) tidak ditandatangani; CRC-32-nya hanya menangkap salah ketik.
- **Bundel dan paket.** Tanda tangan mencakup manifes kanonis, yang mencantumkan setiap berkas beserta ukuran dan SHA-256-nya. Impor menolak tanda tangan yang tidak sah, berkas yang tidak tercantum, ukuran atau hash yang berubah, downgrade, dan (untuk paket v2) rilis yang dicabut vendor, rilis yang dibuat setelah hak pembaruan lisensi berakhir, atau rilis yang dibangun untuk versi engine lain (`app.offline.packages`).

#### 7.5.5 Akar kepercayaan dan kunci pengembangan

`app.offline.trust.trusted` menentukan kunci publik mana yang memverifikasi lisensi dan bundel:

1. Kunci yang tertanam di build: setiap `*.pem` di bawah `api/vendor-keys/` (paling banyak 8). Bila setidaknya satu ada, hanya kunci-kunci inilah akar kepercayaan; konfigurasi tidak dapat menambah atau menggantinya di lingkungan mana pun.
2. Jika tidak ada, kunci Ed25519 di `RS_VENDOR_PUBLIC_KEY` (satu atau beberapa blok PEM, untuk memungkinkan rotasi).
3. Kunci pengembangan (`DEV_VENDOR_PUBLIC_KEY` di `app.config`; pasangan privatnya ada di `deploy/dev-keys/`, sehingga siapa pun dapat menandatangani dengannya) hanya dipercaya di lingkungan pengembangan, dan di sana hanya bila `RS_TRUST_DEV_VENDOR_KEY=true` atau `RS_VENDOR_PUBLIC_KEY` memuatnya; tidak pernah berdampingan dengan kunci bawaan. Kunci ini tidak pernah diterima sebagai kunci bawaan.

Tanpa kunci tepercaya, tidak ada yang lolos verifikasi, tidak ada lisensi yang terpasang, tidak ada bundel yang terimpor, dan instalasi berjalan sebagai Community. Di luar pengembangan, `trust.problem` mencegah API mulai bila `RS_TRUST_DEV_VENDOR_KEY=true` atau bila `RS_VENDOR_PUBLIC_KEY` memuat kunci pengembangan, dan di semua lingkungan bila `RS_VENDOR_PUBLIC_KEY` diatur tetapi tidak memuat kunci Ed25519. Sebuah kunci dikenali melalui `key_id`: 16 karakter heksadesimal pertama dari SHA-256 atas pengodean PEM-nya (`signing.key_id`). Pada commit yang didokumentasikan, `api/vendor-keys/` hanya berisi `README.md`; image rilis harus menambahkan kunci vendor (`LIM-23`).

#### 7.5.6 Keamanan transport

Kontainer RiftScope berkomunikasi satu sama lain dengan HTTP biasa. TLS untuk pengguna diterminasi di depan `C-05 web` oleh reverse proxy atau platform milik operator, dan `RS_COOKIE_SECURE` (atau `RS_PUBLIC_URL` yang berawalan `https://`) menandai cookie sebagai `Secure`. nginx tidak memasang header `Strict-Transport-Security`. Untuk koneksi keluar, Update Server harus `https://` di luar pengembangan; integrasi harus `https` kecuali dilonggarkan (§7.4.6); SMTP memakai TLS implisit pada port 465 dan selain itu STARTTLS bila `RS_SMTP_STARTTLS=true` (nilai bawaan). Transport pemindaian memverifikasi sertifikat target kecuali pemilik target telah menerima sertifikat tersebut di pengaturan pemindaian target.

**Sumber:** `api/app/security.py`, `api/app/main.py`, `api/app/crypto.py`, `api/app/target_auth.py`, `api/app/api_tokens.py`, `api/app/offline/signing.py`, `api/app/offline/trust.py`, `api/app/offline/license.py` (`verify`), `api/app/offline/licensekey.py`, `api/app/offline/bundle.py`, `api/app/offline/packages.py`, `api/app/offline/service.py` (`clock_high_water`), `api/app/offline/online.py`, `api/app/notify.py` (`sign`, pengirim SMTP), `api/app/verification.py` (`new_token`), `api/app/config.py` (`DEV_VENDOR_PUBLIC_KEY`), `api/app/scanning/transport.py`, `api/vendor-keys/README.md`, `deploy/README.md` (Which key is trusted, Keys in a KMS/HSM), `docs/licensing.md` (§8)

### 7.6 Pencatatan audit

#### 7.6.1 Peristiwa

`app.audit.record` menambahkan satu entri untuk setiap tindakan yang relevan bagi keamanan, dalam transaksi basis data yang sama dengan perubahan yang dicatatnya, sehingga keduanya di-commit bersama atau tidak sama sekali. Sebanyak 122 titik pemanggilan pada commit `8dd5ece` menulis aksi berikut (dikelompokkan menurut prefiks; `{a,b}` menyingkat alternatif).

| Area | Aksi |
|---|---|
| Proses masuk | `auth.login` (detail: metode `password` atau `sso`), `auth.login_failed`, `auth.lockout`, `auth.logout` |
| Pengguna dan akses | `user.create`, `user.delete`, `user.role_change`, `user.organization_change`, `user.activate`, `user.deactivate`, `user.password_change`, `user.sso_link`, `api_token.create`, `api_token.revoke` (juga satu per token yang dicabut karena pengguna dinonaktifkan atau diaktifkan; detail: `reason` `user deactivated` atau `user re-enabled`), `organization.{create,update}` |
| Proyek dan otorisasi | `project.{create,update,activate,close,delete}`, `project.roe_upload`, `project.destructive_authorize`, `project.destructive_revoke` |
| Target dan verifikasi | `target.{create,update,delete,ready}`, `target.verify.{dns_txt,well_known}`, `target.verify.letter_upload`, `target.verify.letter_approve`, `target.verification_revoke`, `target.preflight.{allowed,blocked}`, `target.auth.{update,clear,test}`, `target.scan_settings.update` |
| Pemindaian | `scan.{plan,approve,reject,queued,start,stop,blocked,killed,cancelled,interrupted,executed,scheduled}`, `schedule.{create,update,approve,enable,disable,delete,skip,missed,error}`, `scan_preset.{create,update,delete}`, `killswitch.engage`, `killswitch.resume` |
| Konfigurasi pemindaian | `scan_settings.update`, `scan_settings.apk_rule`, `scan_settings.apk_rule_reset`, `scan_config.{import,revert}`, `header_rule.{add,update,reset,delete}`, `wordlist.{add,bulk_add,toggle,default_toggle,delete}`, `nuclei_templates.{upload,remove}` |
| Temuan | `finding.{update,manual_create,severity_confirm,reopened,risk_accept,risk_acceptance_expired,risk_acceptance_ended,compliance_map}`, `finding.{suppressed_by_rule,suppression_released}`, `finding.{retest_start,retest_done,retest_result}`, `finding.{issue_create,issue_unlink,issue_close_comment,fix_claimed_by_tracker}`, `suppression_rule.{create,update,delete}`, `resolution.promote` |
| Spesifikasi dan laporan | `spec.ingest`, `spec.approve`, `function.decide`, `report.generate` |
| Lisensi dan definisi | `license.install`, `license.activate_online`, `bundle.import`, `definitions.{check,install,reject,revoked}`, `updates.settings` |
| AI dan APK | `ai.{propose,approve,reject}`, `apk.analyze`, `apk.deep_analysis`, `apk.review.apply` |
| Integrasi | `notification_channel.{create,update,delete,test}`, `tracker.{connect,update,disconnect}` |

#### 7.6.2 Isi entri

Setiap entri memuat `created_at` (UTC), id dan email aktor (kosong untuk tindakan sistem seperti pemeriksaan definisi otomatis), `action`, `entity_type`, `entity_id`, proyek dan target yang terkait, alamat klien (`SEC-37`), serta objek JSON `details`. Tindakan yang dilakukan dengan token API menambahkan `via_token` (prefiks tampilan token, tidak pernah tokennya). Kata sandi tidak pernah ditulis; entri penggantian kata sandi hanya mencatat bahwa penggantian terjadi. Entri yang mengubah konfigurasi pemindaian juga membuat versi konfigurasi (`app.scan_config_history.note_audit`).

#### 7.6.3 Sifat integritas

- **Rantai hash.** Setiap entri menyimpan `prev_hash` dan `hash` = SHA-256 dari `prev_hash`, satu baris baru, dan JSON kanonis (kunci terurut, pemisah ringkas) dari isi entri. `prev_hash` entri pertama adalah `genesis`. Nama field yang di-hash dibekukan: kolom proyek di-hash dengan nama aslinya, `engagement_id`, sehingga hash yang sudah ada tetap berlaku setelah penggantian nama di migrasi 0018.
- **Urutan linear.** Penulis mengambil advisory lock PostgreSQL tingkat transaksi `0x52696674` sebelum membaca hash sebelumnya, sehingga penulis yang berjalan bersamaan tidak dapat mencabangkan rantai.
- **Hanya-tambah (append-only) di basis data.** Migrasi 0002 menambahkan trigger yang memunculkan `audit_log is append-only: <operation> is not permitted` pada `UPDATE`, `DELETE`, dan `TRUNCATE`.
- **Verifikasi.** `GET /api/audit/verify` (`audit:read`, dipegang oleh `Admin` dan `Lead`) menghitung ulang seluruh rantai dalam batch 5.000 baris dan mengembalikan `ok`, `entries`, dan `first_bad_id`.
- **Membaca.** `GET /api/audit` memfilter, mencari (dengan indeks trigram dari migrasi 0017), dan membagi log ke dalam halaman; `GET /api/audit/facets` mencantumkan nilai filter. Keduanya memerlukan `audit:read`.

#### 7.6.4 Batas jaminan integritas

Rantai ini memperlihatkan jejak perusakan (tamper-evident) terhadap pengubahan atau penghapusan baris satu per satu. Rantai tidak memakai kunci dan ujungnya tidak ditambatkan di luar basis data, sedangkan akun yang menjalankan migrasi adalah pemilik tabelnya (downgrade migrasi 0002 menghapus trigger tersebut). Karena itu, pemegang akun itu dapat menonaktifkan trigger, mengubah baris, dan menghitung ulang setiap hash sesudahnya, dan `/api/audit/verify` akan melaporkan rantai yang bersih. Docstring modul `app.audit` menyatakan bahwa pengakalan semacam itu akan terdeteksi; hal itu hanya berlaku untuk pengubahan sebagian (`OI-21`, `LIM-15`). RiftScope tidak mengaudit penandatanganan dengan kunci vendor; `deploy/README.md` §8 menyarankan agar hal itu dicatat dalam jejak audit KMS atau HSM milik vendor.

**Sumber:** `api/app/audit.py` (`record`, `verify_chain`, `_content`, `_hash`), `api/app/routers/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `api/alembic/versions/0017_audit_log_paging_indexes.py`, `api/alembic/versions/0018_rename_engagement_to_project.py`, `api/app/api_tokens.py` (`via_token`), `api/app/routers/users.py`, `api/app/routers/auth.py`, `api/app/scan_config_history.py`, `api/app/offline/agent.py`, `deploy/README.md` (§8)

### 7.7 Keamanan jaringan

#### 7.7.1 Jaringan kontainer

| Berkas penerapan | Jaringan | Port host yang dipublikasikan | Catatan |
|---|---|---|---|
| `compose.yaml` (root) | `default` (db, api, worker, web); `mobsf`, `internal: true` (api, worker, mobsf) | Tidak ada (hanya `expose`) | `docker-compose.override.yml`, yang digabungkan otomatis bila ada, memublikasikan web pada `8080` dan db pada `127.0.0.1:5432` untuk pengembangan lokal |
| `deploy/docker-compose.offline.yml` | `data`, `internal: true` (db, api); `edge` (api, web) | web pada `${RS_HTTP_PORT:-8080}` | Tanpa worker, tanpa MobSF; `RS_ENV=production`, `RS_AIR_GAPPED=true` |
| `deploy/docker-compose.coolify.yml` | Jaringan bawaan compose (tidak ada jaringan yang dideklarasikan) | Tidak ada (hanya `expose`; platform yang merutekan ke web) | MobSF dan jaringan internal `mobsf`-nya berupa blok yang dikomentari |

Hanya `C-05 web` yang dimaksudkan untuk dapat dijangkau pengguna. `C-02 api` dijangkau melalui reverse proxy `/api/` milik nginx, sehingga lalu lintas peramban bersifat same-origin.

#### 7.7.2 Lalu lintas keluar pemindaian di bawah AI dan engine

RiftScope hanya membangkitkan lalu lintas pemindaian dari kode yang menanyakan `app.scanning.policy.evaluate` sebelum koneksi dibuka (§4.4):

- **Pemeriksaan bawaan, crawl, login ke target, dan probe TLS** hanya mengirim melalui `app.scanning.transport.ScopedHttpClient`.
- **Nuclei dan ZAP** dijalankan dengan `app.scanning.egress_proxy.EgressProxy` per pemindaian sebagai proxy-nya. Proxy ini mendengarkan di `127.0.0.1` pada port ephemeral di dalam proses eksekutor, hanya ada untuk satu pemindaian, dan menutup setiap koneksi saat berhenti.
- **Kebijakan.** Satu-satunya host yang diizinkan adalah hostname target (huruf kecil, tanpa titik di akhir). Port yang diizinkan adalah port milik target ditambah 80 dan 443. Waktu harus berada di dalam jendela otorisasi. Setiap alamat hasil resolve nama tersebut harus dapat diterima: alamat metadata cloud (tujuh alamat tercantum di `METADATA_IPS`, termasuk `169.254.169.254`, `fd00:ec2::254`, dan `168.63.129.16`) memerlukan `allow_metadata_ip` milik proyek; alamat privat, loopback, link-local, reserved, dan alamat non-global lainnya memerlukan `allow_private_ips`. Kedua flag diatur pada proyek oleh pemegang `projects:manage` dan diaudit sebagai `project.update`.
- **Penyematan (pinning).** Koneksi hanya diarahkan ke alamat yang telah diperiksa, sehingga nama yang di-rebind tidak dapat mengalihkannya. Alamat sebuah host dipakai ulang selama 30 detik, tetapi setiap permintaan tetap diputuskan ulang terhadap alamat-alamat tersebut.
- **Yang terlihat oleh proxy.** Untuk tunnel `CONNECT` (HTTPS), proxy memutuskan host, port, jendela waktu, dan alamat saat tunnel dibuka, serta menutup tunnel yang terbuka dalam 0,5 detik setelah penghentian (halt). Untuk permintaan HTTP biasa, proxy juga menegakkan metode yang diizinkan dan path target yang dikecualikan. Di dalam tunnel, proxy tidak dapat melihat metode, path, atau jumlah permintaan (`LIM-02`); penyaring templat Nuclei (`SEC-18`) menahan templat yang membutuhkan hal tersebut.
- **Firewall host.** `deploy/README.md` (Network posture) menyarankan host tanpa rute bawaan (default route) atau firewall lalu lintas keluar yang menolak secara bawaan dan hanya mengizinkan target yang disebut dalam RoE, serta membatasi kontainer engine hanya ke target pada lapisan jaringan. RiftScope tidak menyertakan aturan semacam itu (`LIM-03`); lihat RS-AM §10.

#### 7.7.3 Isolasi MobSF

Di `compose.yaml` root, `C-04 mobsf` hanya terpasang ke jaringan `mobsf`, yang bersifat `internal: true`: API dan worker dapat menjangkaunya, sedangkan MobSF tidak dapat menjangkau apa pun di luar. Port-nya tidak dipublikasikan. MobSF mewajibkan `MOBSF_API_KEY`, yang di kedua sisi diambil dari `RS_MOBSF_API_KEY`, dan mengatur `MOBSF_DOMAIN_MALWARE_SCAN=0` agar tidak mencari domain yang disebut sebuah aplikasi. MobSF tidak berada di belakang proxy ruang lingkup (scope proxy); jaringanlah yang mengurungnya. RiftScope menghapus setiap pemindaian dari MobSF setelah membaca laporannya, kecuali `RS_MOBSF_KEEP_SCANS=true`. Platform yang memasang jaringannya sendiri ke setiap layanan kembali memberi MobSF jalur keluar (`DEC-04`).

#### 7.7.4 Koneksi keluar

| Koneksi | Dari | Ke | Kapan | Kontrol |
|---|---|---|---|---|
| Pemindaian | Eksekutor pemindaian | Target berizin | Pemindaian dan jadwal yang telah disetujui | `SEC-12` sampai `SEC-22` |
| Uji ulang, uji login, pemeriksaan kepemilikan | `C-02 api` (juga ketika worker menjalankan pemindaian) | Target; DNS untuk record TXT | Tindakan pengguna | Gerbang, kebijakan lalu lintas keluar, kebijakan pengambilan untuk verifikasi (`OI-28`, `LIM-07`) |
| Analisis mendalam APK | Eksekutor pemindaian | `C-04 mobsf` | Setelah unggahan APK | Jaringan internal, kunci API |
| Update Server | `C-02 api` (manual); eksekutor pemindaian (mode otomatis) | `RS_UPDATE_SERVER_URL` | Tindakan administrator, atau setiap 6 jam secara bawaan setelah pembaruan otomatis diaktifkan | `SEC-28` |
| Webhook, Jira, GitHub | `C-02 api` (permintaan dan job latar) | URL yang diberikan administrator | Notifikasi, pembuatan dan sinkronisasi isu | `SEC-27` |
| SMTP | `C-02 api` | `RS_SMTP_HOST` | Notifikasi email | TLS seperti di §7.5.6 |
| Penyedia identitas | `C-02 api` | `RS_OIDC_ISSUER` | Proses masuk SSO | OIDC dengan PKCE (`SEC-06`) |
| Model AI | `C-02 api`; eksekutor pemindaian untuk tinjauan kode APK | `RS_AI_BASE_URL` (self-hosted) atau penyedia yang di-hosting | Usulan AI | Redaksi (`SEC-29`); mode yang di-hosting ditolak bila `RS_AIR_GAPPED=true` |

Dengan `RS_AIR_GAPPED=true`, atau tanpa `RS_UPDATE_SERVER_URL`, RiftScope tidak melakukan panggilan apa pun ke vendor. Mode AI bawaan (`heuristic`) tidak melakukan panggilan jaringan.

#### 7.7.5 Penguatan keamanan (hardening) sisi peramban

nginx (`deploy/nginx.conf`, identik dengan `web/nginx.conf` kecuali satu komentar dan indentasi) mengatur `server_tokens off`, serta pada setiap respons memasang `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, dan `Referrer-Policy: same-origin`. Halaman aplikasi web juga membawa Content Security Policy `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`; style `'unsafe-inline'` diperlukan karena pustaka komponen menulis elemen `<style>` saat runtime. nginx mengganti `X-Real-IP` dengan alamat yang terhubung dan memberi API waktu 300 detik untuk menjawab. API sendiri menambahkan `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, dan `Cache-Control: no-store` pada responsnya. `/api/docs` dan `/api/openapi.json` disajikan tanpa proses masuk (`OI-34`).

**Sumber:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `deploy/nginx.conf`, `web/nginx.conf`, `deploy/README.md` (Network posture, APK deep analysis), `api/app/scanning/policy.py` (`METADATA_IPS`, `evaluate`, `scope_ports`), `api/app/scanning/runner.py` (`build_context`), `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/proxy_thread.py`, `api/app/routers/projects.py`, `api/app/routers/findings.py` (thread uji ulang), `api/app/routers/trackers.py`, `api/app/offline/agent.py`, `api/app/offline/online.py`, `api/app/ai/providers/__init__.py`, `api/app/main.py`

### 7.8 Register kontrol keamanan

Setiap kontrol menyebut kode yang mengimplementasikannya dan pengujian otomatis yang menjalankannya. Rujukan pengujian ditulis `file::function` di bawah `api/tests/` kecuali dinyatakan lain; setiap nama telah diperiksa terhadap berkas pengujian pada commit `814d332`, dan diperiksa lagi pada `8dd5ece`. Kontrol yang pengujiannya memiliki celah juga dicatat di Lampiran C.

| SEC-NN | Kontrol | Ancaman yang ditangani | Mekanisme | Kode | Pengujian |
|---|---|---|---|---|---|
| SEC-01 | Hashing kata sandi dan kebijakan kata sandi | Pembobolan hash curian; kata sandi lemah; penemuan akun melalui waktu respons | Argon2id dengan parameter bawaan pustaka; kata sandi baru 12–1.024 karakter; akun tak dikenal diverifikasi terhadap hash tiruan | `api/app/security.py` (`hash_password`, `verify_password`); `api/app/schemas.py` (`PasswordChangeIn`, `UserCreateIn`); `api/app/seed.py` | `test_auth.py::test_wrong_password_and_unknown_user_look_identical`, `test_auth.py::test_seed_admin_does_not_use_a_placeholder_or_short_password`. Panjang minimum untuk pengguna yang dibuat dan kata sandi yang diganti tidak memiliki pengujian langsung (`OI-37`) |
| SEC-02 | Penguncian login dan penolakan seragam | Penebakan kata sandi; mengetahui akun mana yang ada atau terkunci | 10 kegagalan berturut-turut mengunci selama 15 menit, dihitung dengan satu update SQL atomik; satu `401` untuk setiap penolakan; kata sandi saat ini yang salah juga ikut dihitung | `api/app/routers/auth.py` (`login`, `_record_failed_login`, `change_password`); `api/app/config.py` (`max_failed_logins`, `lockout_minutes`) | `test_auth.py::test_lockout_after_repeated_failures`, `::test_lock_expires_and_success_resets_the_counter`, `::test_failed_login_count_is_atomic`, `::test_parallel_failures_lock_the_account`, `::test_wrong_current_passwords_lock_the_account`, `::test_inactive_user_cannot_log_in` |
| SEC-03 | Cookie sesi bertanda tangan | Pemalsuan sesi; pencurian cookie melalui skrip atau melalui HTTP biasa | JWT `HS256` (`sub`, `ver`, `iat`, `exp`), masa berlaku 8 jam; `HttpOnly`, `SameSite=Lax`, `Secure` di belakang https | `api/app/security.py` (`create_session_token`, `decode_session_token`); `api/app/sessions.py` (`issue_session`); `api/app/config.py` (`secure_cookies`) | `test_auth.py::test_login_and_me` (menguji `HttpOnly`), `test_auth.py::test_tampered_session_rejected`, `test_startup_guards.py::test_session_cookies_are_secure_behind_https_unless_told_otherwise`. `SameSite` tidak diuji (`OI-23`) |
| SEC-04 | Pencabutan sesi per pengguna | Penggunaan sesi setelah keluar, penggantian kata sandi, perubahan peran atau organisasi, atau penonaktifan | `users.session_version` dibandingkan pada setiap permintaan dan dinaikkan pada peristiwa-peristiwa tersebut | `api/app/deps.py` (`get_current_user`); `api/app/routers/auth.py` (`logout`, `change_password`); `api/app/routers/users.py` | `test_auth.py::test_password_change_revokes_other_sessions`, `::test_logout_revokes_the_session_on_the_server`, `::test_logout_without_a_valid_session_is_harmless`; `test_rbac.py::test_role_change_revokes_target_sessions`; `test_access_control.py::test_moving_a_viewer_to_another_organization_ends_their_sessions` |
| SEC-05 | Pengaman header CSRF | Pemalsuan permintaan lintas situs | Metode selain `GET`, `HEAD`, `OPTIONS` memerlukan `X-RiftScope-CSRF: 1`, kecuali permintaan yang hanya memakai token | `api/app/main.py` (`csrf_and_headers`); `web/src/lib/api.ts` | `test_auth.py::test_mutations_require_csrf_header`; `test_api_tokens.py::test_csrf_header_is_still_required_for_cookie_sessions`, `::test_bearer_token_authenticates_as_the_user_without_csrf_header` |
| SEC-06 | Proses masuk OIDC dengan PKCE dan penautan akun yang aman | Pengambilalihan akun melalui SSO; hak akses yang diperoleh saat masuk pertama kali; CSRF pada login | Alur authorization code dengan PKCE `S256`, state dan nonce dalam cookie `rs_oidc` bertanda tangan; hanya menautkan email terverifikasi; penyediaan akun otomatis nonaktif secara bawaan, tidak pernah `ClientViewer`, tidak pernah menaikkan hak | `api/app/routers/oidc.py` (`_oauth`, `resolve_sso_user`, `oidc_callback`); `api/app/main.py` (`SessionMiddleware`) | `test_oidc.py::test_links_existing_user_by_verified_email`, `::test_unverified_email_is_not_linked`, `::test_unknown_user_rejected_without_auto_provision`, `::test_existing_subject_wins_over_email`, `::test_disabled_user_rejected`, `::test_auto_provision_never_creates_an_unpinned_client_viewer`, `::test_auto_provisioning_is_audited`. Alur redirect (PKCE, state, nonce) tidak memiliki pengujian otomatis (`OI-25`) |
| SEC-07 | Pengaman kekuatan kunci rahasia | Sesi yang dapat dipalsukan dan rahasia yang dapat didekripsi akibat kunci placeholder atau kunci lemah | API dan worker menolak mulai dengan kunci `change-me…` di mana pun, dan di luar pengembangan dengan kunci `dev-…` atau kunci yang kurang dari 32 karakter | `api/app/config.py` (`secret_key_problem`); `api/app/main.py` (`create_app`); `api/app/worker.py` (`main`) | `test_startup_guards.py::test_the_placeholder_key_is_refused_everywhere`, `::test_a_weak_key_is_refused_outside_development`, `::test_an_unknown_environment_gets_the_production_guards`, `::test_a_good_key_passes` |
| SEC-08 | RBAC di sisi server | Pengguna yang bertindak melampaui perannya | Dependency `require(permission)` pada rute yang dilindungi, dan `has_permission` secara inline bila izin bergantung pada permintaan; satu matriks di `rbac.py`; frontend membaca izin pengguna dari `/api/auth/me` dan hanya menyembunyikan kontrol | `api/app/rbac.py`; `api/app/deps.py` (`require`); `api/app/serializers.py` (`me_out`); `web/src/routes/ProtectedRoute.tsx` | `test_rbac.py::test_every_role_has_a_permission_set`, `::test_client_viewer_is_read_only`, `::test_only_lead_and_admin_can_verify_targets`, `::test_user_endpoints_enforce_roles`; `test_audit.py::test_audit_requires_permission`, `::test_developer_cannot_read_audit`; `test_access_control.py::test_generating_a_report_needs_reports_generate` |
| SEC-09 | Pembatasan per organisasi, gagal tertutup | Client viewer membaca data organisasi lain | Pengguna terbatas hanya melihat organisasinya; `ClientViewer` yang tidak disematkan ke organisasi tidak melihat apa pun; objek yang tidak terlihat menjawab `404` | `api/app/scoping.py` (`visible_projects`, `get_project_or_404`, `get_target_or_404`) | `test_access_control.py::test_unpinned_client_viewer_sees_nothing`, `::test_pinned_client_viewer_sees_only_their_organization`, `::test_created_viewer_is_scoped_end_to_end`, `::test_documents_are_scoped_to_the_owning_project`, `::test_client_viewer_must_be_created_with_an_organization` |
| SEC-10 | Penerbitan, penyimpanan, dan batas token API | Pencurian token dari basis data; akses otomasi yang terlalu luas atau terlalu lama; token milik pengguna yang dinonaktifkan berfungsi lagi | Token acak 256 bit yang ditampilkan sekali, disimpan sebagai SHA-256; kedaluwarsa bawaan 90 hari dan maksimum 365 hari; 25 token aktif per pengguna; token baca-saja ditegakkan menurut metode HTTP; peran saat ini; pengguna nonaktif ditolak; perubahan status aktif pengguna mencabut setiap token yang masih berfungsi (saat dinonaktifkan, dan saat diaktifkan untuk token yang tersisa dari build sebelum `4a246de`) | `api/app/api_tokens.py` (`revoke_all`); `api/app/routers/api_tokens.py`; `api/app/routers/users.py` (`update_user`) | `test_api_tokens.py::test_token_is_shown_once_and_stored_only_as_a_hash`, `::test_expiry_bounds`, `::test_read_only_token_can_only_read`, `::test_invalid_revoked_expired_tokens_and_deactivated_users`, `::test_token_follows_the_users_current_role`, `::test_admin_lists_and_revokes_any_token_others_cannot`, `::test_disabling_a_user_revokes_their_tokens_and_enabling_them_does_not_bring_them_back`, `::test_enabling_an_account_disabled_before_tokens_were_revoked_revokes_them_then` |
| SEC-11 | Persetujuan dan pemberian izin khusus manusia | Otomasi atau token bocor yang menyetujui pemindaian, surat, usulan, risiko, atau pengujian destruktif | `require_human` pada 19 rute; tindakan melalui token ditandai `via_token` di log audit | `api/app/deps.py` (`require_human`, `HumanOnly`); `api/app/audit.py` (`record`) | `test_api_tokens.py::test_human_only_routes_are_exactly_the_approval_and_grant_routes`, `::test_a_token_is_refused_on_every_human_only_route`, `::test_a_token_can_plan_a_scan_but_not_approve_it`, `::test_audit_entries_from_a_session_carry_no_token_note` |
| SEC-12 | Gerbang otorisasi | Bertindak terhadap target tanpa kepemilikan terverifikasi, proyek aktif, RoE bertanda tangan, atau jendela yang terbuka | `gate.evaluate_target`, ditanyakan saat perencanaan, persetujuan, mulai, setiap polling eksekutor, uji ulang, uji login, jadwal, dan rencana AI; constraint `CHECK` basis data di belakangnya | `api/app/gate.py`; `api/app/scanning/dispatch.py` (`_start_refusal`, `enforce_gate`); `api/app/routers/scans.py`; `api/app/scanning/retest.py`; `api/app/models.py` (constraint `Project`, `Target`) | `test_gate.py::test_unverified_target_is_blocked`, `::test_window_closed_is_blocked`, `::test_closed_project_blocks_even_a_ready_target` (11 pengujian dalam berkas itu); `test_scan_queue.py::test_a_queued_scan_is_blocked_if_the_gate_fails_when_it_starts`, `::test_revoking_verification_ends_the_scan_running_on_that_target`, `::test_a_scan_ends_when_its_window_runs_out`, `::test_the_executor_learns_of_a_withdrawal_made_by_another_process`; `test_review_flow.py::test_a_retest_is_not_started_when_the_gate_has_closed`; `test_auth_scan.py::test_test_login_blocked_when_not_actionable`. Constraint tersebut tidak diuji secara langsung (`OI-27`) |
| SEC-13 | Verifikasi kepemilikan | Mengklaim target yang tidak dikendalikan; SSRF melalui pemeriksaan HTTP | DNS TXT, berkas well-known, atau surat bertanda tangan yang disetujui orang kedua; pemeriksaan HTTP disematkan ke alamat publik yang telah diperiksa, tanpa redirect, dengan pembacaan terbatas | `api/app/verification.py`; `api/app/routers/targets.py` (`_run_check`) | `test_verification.py::test_dns_verification_succeeds`, `::test_well_known_verification_succeeds`, `::test_well_known_wrong_token_fails`, `::test_letter_flow_with_four_eyes`, `::test_letter_uploader_cannot_approve_their_own_upload`, `::test_fetcher_refuses_internal_addresses_by_default`, `::test_fetcher_refuses_a_name_with_any_internal_address`, `::test_fetcher_caps_what_it_returns`, `::test_ready_requires_verified` |
| SEC-14 | Kebijakan persetujuan pemindaian | Pemindaian yang mulai tanpa persetujuan seseorang, atau lama setelahnya | Persetujuan manusia; penyetuju kedua opsional (`off`, `destructive`, `always`); persetujuan gugur setelah 24 jam di antrean; rencana yang masukannya berubah tidak disetujui | `api/app/routers/scans.py` (`approve_scan`); `api/app/scanning/settings.py` (`needs_second_approver`); `api/app/scanning/dispatch.py` | `test_workflow.py::test_scan_pauses_for_approval`, `::test_reject_scan`; `test_scan_engine.py::test_second_approver_policy`; `test_scan_schedules.py::test_second_approver_policy_applies_to_schedules`; `test_review_flow.py::test_an_approval_does_not_wait_in_the_queue_for_ever`, `::test_a_plan_is_not_approved_once_the_lists_or_the_credentials_changed` |
| SEC-15 | Kebijakan lalu lintas keluar | Lalu lintas ke host atau port di luar ruang lingkup, di luar jendela waktu, atau ke alamat privat dan metadata | Tolak secara bawaan: host, port, jendela waktu, dan setiap alamat hasil resolve diputuskan per koneksi | `api/app/scanning/policy.py` (`evaluate`, `ip_category`, `scope_ports`); `api/app/scanning/runner.py` (`build_context`) | `test_egress.py::test_out_of_scope_host_is_denied`, `::test_outside_window_is_denied`, `::test_private_and_loopback_denied_by_default`, `::test_metadata_ip_denied_even_when_private_allowed`, `::test_metadata_allowed_only_with_explicit_grant`, `::test_mapped_and_shared_addresses_are_not_public`; `test_scope_hardening.py::test_port_outside_the_scope_is_denied`, `::test_build_context_scopes_the_targets_port_plus_80_and_443`, `::test_a_trailing_dot_names_the_same_host_on_both_sides` |
| SEC-16 | Transport terbatas ruang lingkup untuk pemeriksaan bawaan | Lalu lintas di luar ruang lingkup; DNS rebinding; permintaan yang mengubah status; kemacetan akibat target yang bermusuhan | Setiap permintaan di-resolve, diperiksa, dan hanya dikirim ke alamat yang telah diperiksa; hanya metode aman; batas body, waktu, dan dekompresi; path yang dikecualikan dan tautan logout ditolak | `api/app/scanning/transport.py` (`ScopedHttpClient`) | `test_egress.py::test_transport_allows_in_scope_get`, `::test_transport_denies_out_of_scope`, `::test_transport_rejects_non_safe_methods`, `::test_transport_records_blocked_requests`; `test_scope_hardening.py::test_client_refuses_another_port_on_the_scoped_host`; `test_transport_limits.py::test_headers_dripped_a_byte_at_a_time_are_cut_off`, `::test_a_compressed_body_is_capped_as_it_is_inflated`, `::test_the_total_limit_follows_the_request_timeout` |
| SEC-17 | Proxy keluar per pemindaian untuk engine eksternal | Nuclei atau ZAP menjangkau apa pun di luar ruang lingkup | Proxy loopback per pemindaian; permintaan `CONNECT` dan absolute-form diputuskan oleh kebijakan lalu lintas keluar; metode dan path yang dikecualikan ditegakkan pada HTTP biasa; tunnel ditutup saat penghentian | `api/app/scanning/egress_proxy.py` (`EgressProxy`); `api/app/scanning/proxy_thread.py` | `test_scope_hardening.py::test_proxy_forwards_the_target_port_and_refuses_the_rest`, `::test_proxy_refuses_connect_to_another_port`, `::test_each_plain_http_request_is_a_connection_and_a_decision_of_its_own`; `test_nuclei.py::test_scope_proxy_refuses_everything_once_halted`; `test_review_net.py::test_a_halt_closes_the_tunnels_that_are_open`; job CI `compose` (`.github/smoke-nuclei`, `.github/smoke-zap`) |
| SEC-18 | Penyaring templat Nuclei | Templat yang membuka soketnya sendiri, memakai port lain, atau mengirim metode tidak aman melewati proxy | Hanya templat yang semata-mata memakai HTTP, mengenai target, pada port dalam ruang lingkup, dengan metode yang diizinkan, dan bukan self-contained, intrusive, dos, atau fuzz, yang diserahkan ke Nuclei | `api/app/scanning/nuclei_screen.py`; `api/app/scanning/nuclei.py` | `test_scope_hardening.py::test_nuclei_is_held_to_http_templates`; `test_nuclei.py::test_nuclei_is_given_only_the_screened_templates`, `::test_a_template_for_a_port_out_of_scope_is_left_out`, `::test_the_engine_screens_by_the_ports_the_scope_allows` |
| SEC-19 | Bawaan non-destruktif dan otorisasi destruktif dua kunci | Pengujian yang mengubah data atau brute force tanpa otorisasi tertulis | Hanya `GET`, `HEAD`, `OPTIONS`, kecuali izin proyek (manajer, manusia, RoE bertanda tangan, constraint basis data) dan opt-in pemindaian keduanya ada; diperiksa lagi saat persetujuan dan saat mulai; kelas destruktif dirilis sebagai stub | `api/app/scanning/transport.py` (`DESTRUCTIVE_METHODS`); `api/app/scanning/egress_proxy.py`; `api/app/routers/projects.py` (`authorize_destructive`); `api/app/scanning/destructive.py`; `api/app/models.py` (`ck_project_destructive_requires_roe`) | `test_destructive.py::test_transport_blocks_state_changing_methods_by_default`, `::test_grant_requires_signed_roe`, `::test_tester_cannot_grant`, `::test_destructive_scan_refused_without_project_grant`, `::test_destructive_scan_refused_at_approval_after_revoke`, `::test_every_destructive_class_of_this_build_is_a_stub`; `test_scan_queue.py::test_destructive_grant_is_rechecked_when_the_scan_starts`; `test_workflow.py::test_destructive_classes_are_not_in_any_plan` |
| SEC-20 | Kill switch | Pemindaian yang harus berhenti sekarang juga, di mana pun | `system_state.scanning_halted` yang tersimpan ditambah event di dalam proses yang diperiksa sebelum setiap permintaan; eksekutor melakukan polling ke basis data; pemindaian dalam antrean berakhir sebagai `killed`; melanjutkan pemindaian khusus manusia | `api/app/scanning/killswitch.py`; `api/app/routers/system.py` (`engage_kill_switch`, `resume_scanning`); `api/app/scanning/dispatch.py` | `test_workflow.py::test_kill_switch_blocks_new_scans`, `::test_kill_switch_halts_in_flight_scan`; `test_scan_worker.py::test_the_worker_observes_the_kill_switch_from_the_database`, `::test_the_embedded_loop_never_un_halts_the_api_process`; `test_scan_queue.py::test_the_kill_switch_ends_queued_scans_too`, `::test_nothing_starts_while_the_kill_switch_is_engaged_in_the_database`; `test_zap.py::test_the_time_limit_and_the_kill_switch_stop_zap_and_what_it_started` |
| SEC-21 | Dead-man's switch dan lease eksekutor | Pemindaian yang tidak dapat dihentikan siapa pun lagi (eksekutornya kehilangan basis data) tetap mengirim lalu lintas | Pemindaian mengakhiri dirinya sendiri setelah `RS_SCAN_SIGNAL_GRACE_SECONDS` tanpa polling yang berhasil; pemindaian milik eksekutor yang diam ditutup setelah `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`; start ditolak bila tenggang itu bukan yang lebih pendek di antara keduanya | `api/app/config.py` (`scan_executor_problem`); `api/app/scanning/dispatch.py` (`ExecutorLoop`); `api/app/scanning/monitor.py` (`reap_lost`); `api/app/worker.py` | `test_scan_monitor.py::test_a_scan_nobody_can_stop_any_more_stops_itself`, `::test_an_executor_loop_arms_and_feeds_the_switch`, `::test_the_scans_of_a_lost_executor_are_closed_out`; `test_review_flow.py::test_settings_under_which_a_scan_outlives_its_row_are_refused`, `::test_a_second_worker_under_the_same_id_does_not_start` |
| SEC-22 | Batas laju per target dan anggaran permintaan | Membebani target secara berlebihan; mengirim lebih dari yang direncanakan | Laju 2, 4, atau 8 permintaan per detik menurut intensitas (paling tinggi 50), dibatasi oleh plafon target; satu jam laju per target per proses; `max_requests_per_scan` (5.000) | `api/app/scanning/ratelimit.py`; `api/app/scanning/target_rate.py`; `api/app/scanning/settings.py`; `api/app/scanning/target_settings.py` (`cap_rate`) | `test_egress.py::test_rate_limiter_spaces_requests`; `test_review_flow.py::test_retests_of_one_target_share_its_rate`, `::test_parallel_retests_keep_to_the_targets_ceiling`, `::test_a_retest_has_a_request_budget`; `test_tls_check.py::test_probe_honours_halt_budget_and_rate_limit` |
| SEC-23 | Batas body permintaan | Kehabisan memori atau disk akibat body besar yang dikirim sebelum autentikasi | Batas nginx per location; `BodyLimitMiddleware` paling luar, `413` untuk kelebihan yang dideklarasikan atau dialirkan | `deploy/nginx.conf`; `web/nginx.conf`; `api/app/body_limit.py` | `test_request_limits.py::test_every_file_route_has_a_limit_of_its_own_and_the_rest_the_default`, `::test_file_routes_are_all_known_to_the_limiter`, `::test_an_oversized_request_is_refused_before_it_is_read`, `::test_a_body_longer_than_it_declared_is_cut_off_at_the_limit`, `::test_a_nul_character_is_a_client_error_not_a_crash` |
| SEC-24 | Kontrol admisi | API macet saat terbebani | 16 permintaan di dalam, antrean 10 detik berisi paling banyak 320, lalu `503` dengan `Retry-After`; pemeriksaan kesehatan dikecualikan; start ditolak bila batas tidak muat di dalam pool | `api/app/admission.py`; `api/app/config.py` (`capacity_problem`) | `test_admission.py::test_only_the_limit_is_inside_and_the_rest_wait_their_turn`, `::test_a_request_that_waits_too_long_is_told_the_server_is_busy`, `::test_a_full_queue_refuses_at_once`, `::test_the_health_check_does_not_wait`, `::test_the_limit_must_fit_inside_the_connection_pool` |
| SEC-25 | Validasi unggahan dan unggahan bertahap | Tipe berkas tak terduga; injeksi header melalui nama berkas; penggunaan unggahan milik pengguna lain | Daftar izin tipe dokumen dan batas 15 MB; unggahan bertahap terikat pada pemulainya, diperiksa offset-nya, dibatasi ukurannya, dan kedaluwarsa; izin dan batas per jenis; dua analisis APK per proses | `api/app/documents.py`; `api/app/staging.py`; `api/app/uploads.py`; `api/app/routers/uploads.py`; `api/app/routers/apk.py` | `test_uploads.py::test_an_upload_belongs_to_whoever_started_it`, `::test_a_piece_must_start_where_the_upload_ends`, `::test_an_upload_takes_no_more_than_it_declared`, `::test_each_kind_of_file_has_its_own_limit_and_permission`, `::test_abandoned_uploads_are_removed_and_one_user_holds_only_a_few`; `test_access_control.py::test_download_survives_any_filename`; `test_apk_api.py::test_an_oversized_upload_is_refused`, `::test_a_failed_analysis_gives_its_slot_back` |
| SEC-26 | Penanganan arsip berbahaya | Bom ZIP, banjir entri, banjir keluaran dekompiler, bom bundel | Anggaran baca APK (entri, per entri, total, waktu); batas waktu, heap, dan disk dekompiler; pembaca bundel dibatasi oleh manifes bertanda tangan | `api/app/apk/container.py` (`Limits`); `api/app/apk/decompile.py`; `api/app/offline/bundle.py` | `test_apk_engine.py::test_a_zip_bomb_stops_at_the_read_budget`, `::test_too_many_entries_are_refused`, `::test_an_oversized_entry_makes_its_checks_incomplete_not_clean`, `::test_the_entries_of_a_zip64_archive_are_counted_before_they_are_read`; `test_apk_deep.py::test_a_decompiler_is_stopped_when_it_writes_more_than_it_may`, `::test_a_decompiler_that_is_missing_or_too_slow_is_reported`; `test_offline.py::test_bundle_cannot_expand_beyond_what_its_manifest_declares`, `::test_bundle_manifest_and_signature_must_come_first_and_be_small` |
| SEC-27 | Pengaman SSRF untuk koneksi keluar | URL webhook atau pelacak yang menunjuk ke layanan internal atau endpoint metadata | Hanya `https`, tanpa kredensial di URL, setiap alamat hasil resolve harus publik, koneksi disematkan, tanpa redirect; diperiksa saat disimpan dan saat dikirim | `api/app/outbound.py` (`vet_url`, `send`); `api/app/notify.py`; `api/app/trackers/service.py` | `test_notifications.py::test_guard_refuses_non_public_addresses`, `::test_guard_rules`, `::test_send_connects_to_the_vetted_address_and_does_not_follow_redirects`, `::test_delivery_is_blocked_by_the_guard_at_send_time`, `::test_redirect_response_is_a_permanent_failure`; `test_trackers.py::test_jira_requests_are_blocked_when_the_host_turns_internal`, `::test_a_saved_token_is_not_carried_to_another_jira_server` |
| SEC-28 | Pembatasan kanal Update Server | Lalu lintas vendor yang tidak terenkripsi atau dialihkan; panggilan dari instalasi yang terisolasi penuh dari jaringan | `https://` di luar pengembangan; tanpa redirect; nonaktif bila terisolasi penuh atau tidak dikonfigurasi; mode otomatis hanya bila administrator mengaktifkannya dan lisensi mencakup pembaruan; token instans dienkripsi; semua yang diterima diverifikasi | `api/app/offline/online.py` (`problem`, `_client`); `api/app/offline/agent.py`; `api/app/offline/updates.py` | `test_online_activation.py::test_the_address_must_be_https_outside_development`, `::test_off_when_not_configured_or_air_gapped`, `::test_what_the_server_sends_is_verified_here`; `test_update_agent.py::test_a_new_install_checks_only_when_asked`, `::test_air_gapped_or_no_server_is_off_whatever_was_chosen`, `::test_switched_off_nothing_is_asked_of_the_vendor`, `::test_automatic_needs_a_license_that_includes_updates`; `test_online_updates.py::test_a_package_signed_with_another_key_is_refused_even_when_the_catalog_lists_it` |
| SEC-29 | Redaksi rahasia | Rahasia yang tersimpan dalam bukti atau terkirim ke model | Satu redaktor menyamarkan rahasia dan PII berdasarkan pola; lapisan AI juga membersihkan kredensial target tersimpan yang persis sama sebelum dan sesudah prompt disusun; log permintaan menyamarkan kredensial | `api/app/redaction.py`; `api/app/secret_patterns.py`; `api/app/ai/redaction.py`; `api/app/scanning/normalize.py` | `test_ai_safety.py::test_redaction_masks_secrets_in_every_form`, `::test_stored_target_credentials_never_reach_a_model`, `::test_redaction_runs_in_linear_time_on_hostile_input`, `::test_more_credential_shapes_are_masked`; `test_ai.py::test_redaction_strips_secrets_and_pii`; `test_auth_scan.py::test_api_key_in_query_is_scrubbed_from_request_log` |
| SEC-30 | Batas AI yang hanya mengusulkan | AI mengirim lalu lintas atau mengubah data tanpa keterlibatan seseorang; injeksi prompt melalui bukti | Usulan hanya diterapkan setelah disetujui (`ai:approve`, khusus manusia); rencana yang disetujui menjadi pemindaian yang menunggu persetujuan; data tidak tepercaya dipagari dengan nonce per panggilan; mode yang di-hosting ditolak bila terisolasi penuh; tinjauan kode APK oleh model yang di-hosting memerlukan `RS_APK_REVIEW_HOSTED` | `api/app/ai/service.py`; `api/app/ai/agents/planner.py`; `api/app/ai/prompts.py`; `api/app/ai/providers/__init__.py` (`current_mode`); `api/app/routers/ai.py` | `test_ai.py::test_planner_approve_creates_awaiting_scan`, `::test_data_boundary_fences_with_nonce`, `::test_mode_selection_and_airgap_guard`, `::test_developer_can_propose_but_not_approve`, `::test_client_viewer_cannot_propose`, `::test_triage_reject_leaves_finding_untouched`; `test_ai_safety.py::test_a_proposal_can_only_be_decided_once` |
| SEC-31 | Pengodean keluaran laporan dan ekspor | Injeksi skrip di laporan; injeksi formula di spreadsheet; laporan yang mengambil konten eksternal | Escaping HTML; PDF dirender secara luring dengan JavaScript nonaktif dan setiap permintaan selain `data:` dibatalkan; formula dijinakkan; karakter kontrol dibuang | `api/app/reporting/html.py`; `api/app/reporting/html_to_pdf.cjs`; `api/app/reporting/textsafe.py` (`defuse_formula`) | `test_report_html.py::test_text_from_findings_is_escaped`, `::test_the_document_loads_nothing_from_outside`; `test_report_integrity.py::test_csv_export_defuses_formulas`, `::test_xlsx_export_stores_strings_not_formulas`, `::test_exports_drop_control_characters_instead_of_failing`; `test_trackers.py::test_evidence_cannot_get_out_of_its_code_block` |
| SEC-32 | Enkripsi rahasia tersimpan | Pengungkapan atau perusakan kredensial di basis data | Fernet dengan kunci yang diturunkan dari `RS_SECRET_KEY` melalui HKDF-SHA256; rahasia tidak pernah dikembalikan oleh API | `api/app/crypto.py`; `api/app/target_auth.py`; `api/app/routers/targets.py`; `api/app/routers/notifications.py`; `api/app/routers/trackers.py`; `api/app/offline/online.py` | `test_auth_scan.py::test_secret_encryption_round_trip_and_rotation`, `::test_set_get_clear_auth_hides_secret`; `test_notifications.py::test_webhook_secret_is_encrypted_and_never_returned`; `test_trackers.py::test_connection_token_is_encrypted_and_never_returned` |
| SEC-33 | Akar kepercayaan vendor; kunci pengembangan ditolak | Lisensi yang ditandatangani sendiri; kepercayaan pada kunci yang pasangan privatnya bersifat publik | Kunci bawaan mengunci kepercayaan; kunci yang dikonfigurasi hanya dipakai bila tidak ada kunci bawaan; kunci pengembangan hanya di pengembangan dan hanya bila diminta; selain itu API tidak mau mulai | `api/app/offline/trust.py` (`trusted`, `problem`); `api/app/main.py` (`create_app`) | `test_trust.py::test_nothing_is_trusted_by_default`, `::test_the_development_key_must_be_asked_for_and_only_in_development`, `::test_built_in_keys_cannot_be_added_to_or_replaced`, `::test_with_no_trusted_key_the_install_is_community`; `test_startup_guards.py::test_the_app_does_not_start_on_a_bad_key_or_the_development_vendor_key` |
| SEC-34 | Verifikasi lisensi dan anti-rollback | Lisensi yang dipalsukan, diubah, dipindahkan, diputar ulang, atau dihidupkan kembali dengan memundurkan jam | Ed25519 atas byte payload; batas 64 KiB; pengikatan ke instalasi; penanda tanggal tertinggi (clock high-water mark); lisensi yang lebih lama tidak dapat menggantikan yang lebih baru | `api/app/offline/license.py` (`verify`); `api/app/offline/licensekey.py`; `api/app/offline/service.py` | `test_offline.py::test_signing_roundtrip_and_tamper`, `::test_license_states`, `::test_clock_set_back_does_not_revive_a_license`, `::test_install_refuses_older_license_than_the_active_one`, `::test_signed_license_with_bad_fields_is_rejected`, `::test_oversized_license_upload_is_refused`; `test_licensekey.py::test_a_round_trip_keeps_the_signed_bytes`; `test_activation.py::test_offline_activation_end_to_end` |
| SEC-35 | Verifikasi bundel dan paket bertanda tangan | Konten yang dirusak, disisipi, di-downgrade, atau ditarik | Tanda tangan manifes diperiksa sebelum konten dibaca; hanya berkas yang tercantum, dengan ukuran dan hash; tanpa path yang tidak aman; pemeriksaan downgrade, pencabutan, engine, dan hak penggunaan | `api/app/offline/bundle.py` (`verify`, `check_manifest`); `api/app/offline/package.py`; `api/app/offline/packages.py` | `test_offline.py::test_bundle_bad_signature`, `::test_bundle_content_tamper_detected`, `::test_bundle_downgrade_rejected`, `::test_bundle_rejects_files_the_manifest_does_not_list`, `::test_bundle_signature_is_checked_before_content_is_read`; `test_definitions.py::test_a_bundle_signed_with_another_key_is_refused`, `::test_a_tampered_package_is_refused`, `::test_a_withdrawn_release_never_installed_here_does_not_install_from_an_older_file` |
| SEC-36 | Log audit berantai hash, hanya-tambah (append-only) | Perubahan atau penghapusan catatan yang tidak terdeteksi; penyangkalan tindakan | Rantai SHA-256 yang ditulis di bawah advisory lock dalam transaksi yang sama dengan perubahan; trigger memblokir `UPDATE`, `DELETE`, `TRUNCATE`; endpoint verifikasi | `api/app/audit.py`; `api/app/routers/audit.py`; `api/alembic/versions/0002_phase1_engagement_authorization_core.py` | `test_audit.py::test_actions_are_recorded_with_a_chain`, `::test_chain_verifies_clean`, `::test_tampering_breaks_the_chain`, `::test_audit_log_is_append_only_at_the_database`, `::test_hash_format_is_frozen`; `test_access_control.py::test_user_lifecycle_is_audited_without_secrets`, `::test_password_change_is_audited_without_the_password`. Penghitungan ulang secara penuh tidak dapat dideteksi (`OI-21`) |
| SEC-37 | Alamat klien tepercaya untuk catatan audit | Alamat palsu di log audit | `X-Real-IP`, yang ditimpa nginx dengan alamat yang terhubung; `X-Forwarded-For` diabaikan; peer soket sebagai cadangan | `api/app/deps.py` (`client_ip`); `deploy/nginx.conf` | `test_access_control.py::test_audit_ip_comes_from_the_proxy_not_the_client` |
| SEC-38 | Header keamanan peramban dan proxy same-origin | Clickjacking, MIME sniffing, injeksi skrip, penyimpanan respons sensitif di cache | nginx: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, CSP pada halaman aplikasi, `server_tokens off`; API: `nosniff`, `Referrer-Policy`, `Cache-Control: no-store` | `deploy/nginx.conf`; `web/nginx.conf`; `api/app/main.py` (`csrf_and_headers`) | Tidak ada pengujian otomatis (`OI-23`) |
| SEC-39 | Isolasi jaringan basis data dan MobSF | Akses langsung ke basis data; MobSF menghubungi internet | Jaringan `data` internal (compose luring); jaringan `mobsf` internal (compose root); tidak ada port API, basis data, atau MobSF yang dipublikasikan | `compose.yaml` (`networks`, layanan `mobsf`); `deploy/docker-compose.offline.yml` | Tidak ada pengujian otomatis atas isolasi; job CI `compose` hanya membuktikan bahwa worker dapat menjangkau MobSF (`OI-24`) |
| SEC-40 | Kontainer tanpa hak istimewa dan unduhan engine yang terverifikasi | Dampak proses yang disusupi; biner engine yang dirusak | Image API berjalan sebagai pengguna `riftscope` (uid 10001); image air-gapped mulai tanpa jaringan; unduhan Nuclei dan ZAP diperiksa terhadap SHA-256 saat build | `api/Dockerfile`; `deploy/Dockerfile.api` | Job CI `airgapped-image` (memeriksa uid 10001 dan start dengan `--network none`). Verifikasi checksum tidak memiliki pengujian; unduhan jadx dan apktool tidak diverifikasi checksum-nya dan MobSF ditarik sebagai `latest` (`OI-26`, `LIM-16`) |

#### 7.8.1 Kontrol per invarian

| Invarian (§2.3) | Kontrol |
|---|---|
| 1. Hanya target berizin | `SEC-12`, `SEC-13`, `SEC-14`, `SEC-15` |
| 2. AI mengusulkan, manusia menyetujui, engine bertindak | `SEC-30`, `SEC-11`, `SEC-14` |
| 3. Non-destruktif secara bawaan | `SEC-19`, `SEC-16`, `SEC-17`, `SEC-18` |
| 4. Ruang lingkup ditegakkan di bawah AI | `SEC-15`, `SEC-16`, `SEC-17`, `SEC-18`, `SEC-20`, `SEC-21`; firewall host (RS-AM §10) menambahkan penegakan pada lapisan jaringan |

**Sumber:** berkas yang disebut di kolom Kode; `api/tests/` (setiap fungsi pengujian yang dirujuk diverifikasi menurut namanya); `.github/workflows/ci.yml` (job `compose`, `airgapped-image`); `README.md` (Non-negotiable invariants)

## 8. Desain non-fungsional

### 8.1 Kinerja dan kapasitas

#### 8.1.1 Sasaran

Repositori RiftScope tidak menyatakan persyaratan kinerja formal. Dua sumber memberikan kriteria:

- Laporan uji beban (`docs/load-test-2026-11-13.md`) menggambarkan pita "berjalan baik" (works well) sebagai 95 % permintaan yang dijawab dalam waktu kurang dari 1,5 s.
- Dokumen persyaratan definisi di repositori Update Server (`UpdateServer/docs/requirements/scan-definitions-and-updates.md`, NFR-03) menetapkan sasaran awal untuk pemrosesan definisi, "untuk dikonfirmasi dengan pengukuran Fase 1" (to confirm with Phase 1 measurements): `cve-db` penuh terkompresi ≤ 150 MB; delta `cve-db` harian ≤ 5 MB; validasi dan aktivasi `cve-db` penuh ≤ 2 menit pada perangkat keras acuan; pencarian CVE per banner atau komponen ≤ 5 ms pada p95; aktivasi paket aturan apa pun ≤ 10 detik.

#### 8.1.2 Hasil pengukuran

Angka di bawah ini dikutip dari laporan uji beban. Bagian 1–6 laporan diukur pada commit RiftScope `1dfa8b2`; bagian 8 mengulang ramp setelah kontrol admisi dan paging di sisi server ditambahkan. Keduanya bukan build yang didokumentasikan, `814d332`; pengukuran tidak diulang untuk dokumen ini (`OI-35`).

| Ukuran | Sasaran atau kriteria | Hasil ukur (bagian laporan) | Penilaian |
|---|---|---|---|
| Latensi interaktif, campuran halaman nyata, satu proses API | 95 % di bawah 1,5 s | Setelah perbaikan: 200 pengguna p95 186 ms; 300 pengguna p95 715 ms; 400 pengguna p95 1.831 ms; tanpa galat hingga 400 pengguna (§8) | Terpenuhi hingga 300 pengguna bersamaan |
| Perilaku di atas kapasitas | Server yang kelebihan beban langsung menolak dan pulih seiring turunnya beban (`app.admission`) | 800 pengguna: 47 % dijawab `503`, pemeriksaan kesehatan langsung menjawab; timeout pool di log API: tidak ada, dibandingkan 144–506 per eksekusi sebelumnya (§8) | Terpenuhi |
| Sama, sebelum perbaikan | Sama | Berjalan baik hingga ~20 pengguna; mulai 80 pengguna API macet: CPU turun ke 4 %, permintaan menunggu 30 s lalu menghasilkan 500, `/api/health` berhenti menjawab (§1, §3.1) | Digantikan oleh `SEC-24` |
| Proses masuk (Argon2) | Tidak dinyatakan | 5 proses masuk/s per inti, masing-masing 0,17 s; 16 sekaligus masing-masing 3,1 s dan 1 GB (§3.3) | Tidak berubah setelah perbaikan (§8) |
| Laporan teknis, 400 temuan | Dalam batas `proxy_read_timeout` nginx 300 s | PDF 9 s, DOCX 7 s bila sendirian; masing-masing 25–28 s bila tiga sekaligus; ~3 GB memori host untuk tiga laporan (§3.3) | Masih dalam batas timeout; DOCX dibangun di dalam proses API dan memperlambat permintaan lain selama berjalan |
| `GET /api/audit/verify` | Tidak dinyatakan | 0,45 s CPU per 20.000 entri audit, pada setiap pemuatan halaman Audit (§3.3) | Bertambah seiring pertumbuhan log; hanya diukur pada `1dfa8b2`. Pada `814d332` halaman Audit memintanya sekali per kunjungan dan menyimpan jawabannya selama 5 menit |
| Pemeriksaan pemindaian bawaan | Tidak dinyatakan | 8 pemindaian sekaligus memakai 15 % dari satu inti dan 137 MB (§2) | Tanpa sasaran; diukur pada `1dfa8b2` |
| Sasaran definisi NFR-03 | Seperti di §8.1.1 | Tidak diukur | Belum terverifikasi |

Tabel tahapan dikutip dari laporan (§8, "RiftScope, real page mix, after"; satu proses; rangkaian pengujian API sedang berjalan di mesin yang sama selama eksekusi ini, sehingga hasilnya cenderung lebih rendah daripada semestinya). Kolom: pengguna, permintaan per detik, % galat, latensi p50 dan p95 (ms), CPU API (% dari satu inti), memori API (MB).

| pengguna | req/dtk | % galat | p50 | p95 | CPU API | MB API |
|---|---|---|---|---|---|---|
| 20 | 7,0 | 0 | 10 | 61 | 9 | 186 |
| 50 | 17,3 | 0 | 11 | 71 | 19 | 213 |
| 100 | 35,8 | 0 | 12 | 75 | 35 | 260 |
| 150 | 51,2 | 0 | 17 | 99 | 52 | 315 |
| 200 | 69,2 | 0 | 25 | 186 | 67 | 318 |
| 300 | 95,1 | 0 | 256 | 715 | 98 | 366 |
| 400 | 97,9 | 0 | 1.400 | 1.831 | 99 | 388 |
| 800 | 157,5 | 47,0 | 4.071 | 5.081 | 99 | 408 |

#### 8.1.3 Kondisi pengujian

Sebagaimana dinyatakan dalam laporan (§1, §5):

- "Pengguna bersamaan" (concurrent user) adalah orang yang sudah masuk dan membuka satu halaman setiap 5–15 s (rata-rata 10 s); 20 pengguna bersamaan biasanya setara dengan 60–100 orang yang masuk selama satu hari kerja.
- Stack: PostgreSQL 16 dengan pengaturan bawaan, satu proses uvicorn, nginx dengan `nginx.conf` milik repositori, dijalankan secara native (tidak ada daemon Docker yang tersedia). API, basis data, nginx, dan pembangkit beban masing-masing disematkan ke inti CPU-nya sendiri pada mesin 4 inti, 16 GB (inti Intel Xeon 2,1 GHz).
- Data: 201 pengguna dalam lima peran, 10 organisasi, 40 proyek, 403 target, 1.360 pemindaian, 16.006 temuan, 72.000 baris log permintaan, 138 laporan, 20.000 entri audit, dan lisensi Enterprise yang ditandatangani dengan kunci pengembangan.
- Beban: Locust 2.47, ramp bertahap 50–60 s per tahap; tampilan halaman melakukan panggilan yang dilakukan aplikasi React pada setiap halaman (dibaca dari `web/src`, bukan direkam dari peramban). Pemindaian nyata hanya dijalankan terhadap server tiruan (stub) di `127.0.0.1`.
- Keterbatasan: satu eksekusi per skenario (perkirakan ±10–15 %); tidak ada proxy TLS, jaringan Docker, atau latensi jaringan nyata di jalurnya; Python 3.13 (laporan menyatakan image memakai 3.12; pada `814d332`, `api/Dockerfile` memakai 3.12 dan `deploy/Dockerfile.api` 3.13; OI-52). Tidak diuji beban: Nuclei, ZAP, jadx dan apktool, MobSF, unggahan APK berukuran realistis, proses masuk OIDC, integrasi keluar, penyusunan draf oleh AI.

#### 8.1.4 Model kapasitas

Satu proses API melayani permintaan pada satu inti CPU. Ukuran yang direkomendasikan laporan (§2) untuk hingga ~20 pengguna dalam kondisi bawaan adalah `api` 2 vCPU dan 4 GB, `db` 1 vCPU, 2 GB, dan SSD 20 GB, `web` 0,5 vCPU dan 256 MB, `worker` 2 vCPU dan 4 GB, serta `mobsf` 2 vCPU dan 4–8 GB (perkiraan); pada satu host, 4 vCPU dan 8 GB tanpa MobSF, atau 8 vCPU dan 16 GB dengan MobSF, ZAP, dan dekompilasi APK. Bagian 8 menyatakan bahwa setelah perbaikan, ukuran ini mampu menampung sepuluh kali lipat pengguna atau lebih, bahwa di atas sekitar 300 pengguna solusinya adalah menambah proses API, dan bahwa memori per proses adalah 0,2–0,5 GB. Proses API tambahan ditempatkan di belakang `C-05 web` dengan `RS_BACKGROUND_JOBS=false` pada semua proses kecuali satu, sehingga pengirim notifikasi dan sweep per jam hanya berjalan sekali (`deploy/README.md`, Capacity of the API process). Setiap proses memiliki pool basis datanya sendiri (hingga 30 koneksi dengan nilai bawaan), sehingga `max_connections` PostgreSQL harus mencukupi semua proses API dan semua worker.

**Sumber:** `docs/load-test-2026-11-13.md` (§1, §2, §3, §5, §8), `tools/loadtest/README.md`, `deploy/README.md` (Capacity of the API process), `api/app/admission.py`, `api/app/config.py`, `api/Dockerfile`, `deploy/Dockerfile.api`, `web/src/features/audit/AuditPage.tsx`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§9, NFR-03)

### 8.2 Konkurensi dan batas

Pengaturan di bawah ini adalah variabel lingkungan (referensi lengkap: RS-AM §5.2), kecuali yang ditandai *konfigurasi pemindaian*, yang disimpan di basis data dan diedit di **System → Scan configuration**.

| Batas | Pengaturan (nilai bawaan; rentang) | Ditegakkan oleh | Jika terlampaui |
|---|---|---|---|
| Permintaan di dalam satu proses API | `RS_MAX_CONCURRENT_REQUESTS` (16; 1–32) | `app.admission` | Permintaan menunggu gilirannya |
| Menunggu giliran | `RS_REQUEST_QUEUE_SECONDS` (10; 0,05–120) | `app.admission` | `503` dengan `Retry-After: 2` |
| Permintaan yang menunggu | 20 per slot yang diizinkan (320 secara bawaan), tetap | `app.admission` (`WAITING_PER_SLOT`) | `503` seketika |
| Thread permintaan | 40 (pool bawaan Starlette), tetap | `app.admission` (`THREAD_POOL_SIZE`) | Batas admisi tetap di bawahnya |
| Koneksi basis data per proses | `RS_DB_POOL_SIZE` (10; 1–500) + `RS_DB_MAX_OVERFLOW` (20; 0–500), `pool_pre_ping` aktif | `app.db.get_engine` | API menolak mulai bila `RS_MAX_CONCURRENT_REQUESTS` tidak lebih kecil dari jumlah keduanya |
| Pemindaian yang berjalan bersamaan | *Konfigurasi pemindaian* `max_concurrent_scans` (2; 1–20) dan plafon `concurrent_scans` dari lisensi; satu pemindaian per target | `app.scanning.dispatch` | Pemindaian tetap `queued` |
| Laju permintaan per target | *Konfigurasi pemindaian* `rate_passive` / `rate_active` / `rate_thorough` (2 / 4 / 8 permintaan/s, paling tinggi 50); `max_rate_per_second` milik target; Nuclei `nuclei_rate_limit` (20) | `app.scanning.ratelimit`, `app.scanning.target_rate` | Pengirim menunggu |
| Permintaan per pemindaian | *Konfigurasi pemindaian* `max_requests_per_scan` (5.000; 0–1.000.000) | `app.scanning.transport` | Permintaan berikutnya ditolak dan dicatat |
| Waktu jalan engine | *Konfigurasi pemindaian* `nuclei_timeout_seconds` (3.600), `zap_timeout_seconds` (900); `RS_ZAP_MEMORY_MB` (1024) | `app.scanning.nuclei`, `app.scanning.zap` | Engine dihentikan; hasil parsial disimpan |
| Analisis APK di dalam permintaan | 2 per proses API; `RS_APK_ANALYSIS_SECONDS` (120; 5–280); `RS_APK_MAX_MB` (200; 1–500) | `app.routers.apk`, `app.apk.container` | `429` untuk analisis ketiga; pemeriksaan yang melewati tenggat dinyatakan tidak lengkap |
| Analisis mendalam APK | Satu job pada satu waktu per eksekutor; `RS_MOBSF_TIMEOUT_SECONDS` (1800), `RS_APK_DECOMPILE_SECONDS` (900), `RS_APK_DECOMPILE_MEMORY_MB` (2048), `RS_APK_DECOMPILE_DISK_MB` (4096) | `app.apk.pipeline`, `app.apk.decompile`, `app.apk.mobsf` | Tahap tersebut gagal dengan alasannya; tahap lain tetap berjalan |
| Unggahan bertahap | 3 yang belum selesai per pengguna; 1 jam tanpa aktivitas; 8 MB per potongan | `app.staging` | Yang paling lama dibuang; unggahan yang diam dihapus |
| Token API | 25 aktif per pengguna | `app.routers.api_tokens` | Pembuatan ditolak |
| Panggilan AI | `RS_AI_TIMEOUT_S` (60), `RS_AI_TOTAL_TIMEOUT_S` (240), bukti dipotong hingga `RS_AI_MAX_EVIDENCE_CHARS` (6000) | `app.ai.service`, provider | Usulan gagal dengan alasannya; bila sebagian batch sudah dijawab, jawaban itu disimpan dan usulan menyebutkannya |
| Notifikasi | `RS_NOTIFY_TIMEOUT_SECONDS` (10); 5 percobaan | `app.notify` | Dicoba ulang, lalu dihentikan |
| Waktu tunggu proxy terhadap API | nginx `proxy_read_timeout 300s` | `C-05 web` | `504` dari nginx |

Pengaturan waktu eksekutor (nilai bawaan; rentang): `RS_SCAN_POLL_SECONDS` (2; 0,2–60), `RS_SCHEDULE_TICK_SECONDS` (30; 1–3.600), `RS_SCAN_SIGNAL_GRACE_SECONDS` (60; 0–3.600; tidak pernah kurang dari lima polling), `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` (180; 30–86.400), `RS_SCAN_SHUTDOWN_GRACE_SECONDS` (20; 0–600), `RS_SCAN_APPROVAL_MAX_AGE_HOURS` (24; 0–8.760), dan `RS_SCHEDULE_MISFIRE_GRACE_HOURS` (6; 0–168). Eksekutor menolak mulai bila tenggang sinyal efektif tidak lebih pendek dari timeout eksekutor, atau bernilai 0 dengan worker eksternal (`Settings.scan_executor_problem`).

Pekerjaan yang tidak terikat pada slot API berjalan di thread latar: pemindaian dan job APK di eksekutor, uji ulang di thread proses API yang menerima permintaan, serta pengirim notifikasi dan sweep di proses dengan `RS_BACKGROUND_JOBS=true`.

**Sumber:** `api/app/config.py` (`Settings`, `capacity_problem`, `scan_executor_problem`), `api/app/admission.py`, `api/app/db.py`, `api/app/scanning/settings.py` (`ScanSettings`), `api/app/scanning/target_settings.py`, `api/app/scanning/dispatch.py`, `api/app/routers/apk.py`, `api/app/apk/container.py`, `api/app/apk/pipeline.py` (`MAX_PARALLEL`), `api/app/staging.py`, `api/app/api_tokens.py`, `api/app/ai/service.py`, `api/app/notify.py`, `api/app/routers/findings.py`, `deploy/nginx.conf`, `deploy/README.md` (Running scans in a separate worker)

### 8.3 Keandalan dan pemulihan

#### 8.3.1 Mode eksekutor

Dengan `RS_SCAN_WORKER=embedded`, API menjalankan pemindaian di thread-nya sendiri, dan me-restart API mengakhiri pemindaian tersebut: saat start berikutnya, pemindaian itu ditandai gagal (terputus), sedangkan pemindaian dalam antrean dipertahankan dan dimulai sesudahnya (`LIM-25`). Dengan `RS_SCAN_WORKER=external`, API hanya memasukkan pemindaian yang disetujui ke antrean dan `python -m app.worker` mengklaim serta menjalankannya, sehingga restart API tidak mengakhiri pemindaian (`DEC-03`). Kedua proses hanya berbagi basis data.

#### 8.3.2 Restart dan penghentian worker

- `SIGTERM` atau `SIGINT` membuat worker berhenti secara tertib (drain): worker tidak memulai apa pun lagi, meminta pemindaian yang berjalan untuk berakhir pada permintaan berikutnya, dan menunggu hingga `RS_SCAN_SHUTDOWN_GRACE_SECONDS` agar masing-masing menyimpan temuannya; berkas compose root memberinya `stop_grace_period: 30s`.
- Bila loop worker berakhir karena galat, worker berhenti secara tertib dan keluar dengan status 1; berkas compose root menjalankannya kembali (`restart: unless-stopped`).
- Saat mulai, worker hanya menutup pemindaian yang ditinggalkan dalam keadaan berjalan oleh `RS_SCAN_WORKER_ID` miliknya sendiri, dan menolak mulai selama worker lain yang masih hidup melapor dengan id yang sama.
- Worker yang mulai sebelum API menerapkan migrasi akan berhenti pada skema lama dan dijalankan lagi oleh kebijakan restart-nya (komentar di `compose.yaml`).

#### 8.3.3 Pemulihan pemindaian

- Setiap eksekutor menulis heartbeat ke `scan_executors` pada setiap polling. Pemindaian berjalan yang eksekutornya diam selama `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` ditutup sebagai gagal (terputus) oleh eksekutor lain mana pun, atau oleh thread pemeliharaan API, yang berjalan setiap menit di proses dengan `RS_BACKGROUND_JOBS=true`. Sebuah eksekutor baru dinyatakan hilang pada pengamatan kedua, sehingga pembaca yang baru pulih dari gangguan basis data tidak bertindak berdasarkan data usang.
- Eksekutor yang tidak dapat membaca basis data selama `RS_SCAN_SIGNAL_GRACE_SECONDS` mengakhiri pemindaiannya sendiri (dead-man's switch, `SEC-21`).
- Temuan disimpan saat sebuah eksekusi berakhir; eksekutor yang dimatikan paksa kehilangan temuan dari pemindaian yang sedang dijalankannya, sedangkan log permintaan dan tahap yang tercatat hingga laporan terakhirnya tetap ada (`LIM-05`).
- Pemindaian yang disetujui dan menunggu lebih lama dari `RS_SCAN_APPROVAL_MAX_AGE_HOURS` diblokir; eksekusi terjadwal yang baru ditemukan lebih dari `RS_SCHEDULE_MISFIRE_GRACE_HOURS` setelah waktunya dicatat sebagai terlewat, dan jadwal berpindah ke waktu berikutnya.
- Job analisis mendalam APK yang sedang berjalan saat eksekutornya berhenti dimulai sekali lagi bila berkasnya masih ada (`MAX_ATTEMPTS` = 2); job yang menjatuhkan eksekutornya untuk kedua kalinya ditutup sebagai gagal. Berkas APK dihapus saat job selesai, gagal, atau dihentikan.
- Dalam mode embedded, API menghapus direktori kerja yang ditinggalkan eksekusi engine dari proses yang dimatikan (`app.workdirs.sweep_stale`).

#### 8.3.4 Kill switch

Sumber kebenaran kill switch adalah baris `system_state`. Proses yang mengaktifkannya memasang flag di dalam prosesnya pada permintaan yang sama; eksekutor membaca baris tersebut pada setiap polling (`RS_SCAN_POLL_SECONDS`), menghentikan pemindaian yang berjalan, dan mengakhiri pemindaian dalam antrean sebagai `killed`. Worker mengikuti baris itu ke dua arah, penghentian maupun pelanjutan. Proses API memasang flag-nya dari hasil polling tetapi hanya menghapusnya pada permintaan yang melanjutkan pemindaian, sehingga polling tidak dapat membatalkan penghentian sesaat setelah seseorang mengaktifkan switch (`killswitch.mirror_from_db`). Worker yang tidak dapat membaca basis data menghentikan pemindaiannya setelah tenggang sinyal (`SEC-20`, `SEC-21`).

#### 8.3.5 Percobaan ulang

| Apa | Perilaku percobaan ulang | Kode |
|---|---|---|
| Pengiriman notifikasi | 5 percobaan; jeda 30, 120, 600, dan 1.800 s sebelum percobaan ke-2 sampai ke-5; penolakan oleh pengaman SSRF atau redirect bersifat permanen | `app.notify` (`MAX_ATTEMPTS`, `BACKOFF_SECONDS`) |
| Komentar penutupan di pelacak isu | Percobaan terbatas, upaya terbaik (best effort) | `app.trackers.service` |
| Pemeriksaan definisi otomatis | Setelah kegagalan: 5 menit, berlipat dua hingga satu hari, jitter ±20 %, tidak pernah lebih cepat dari `Retry-After` server; setelah berhasil: interval ±10 % | `app.offline.agent` |
| Koneksi pemindaian yang dipertahankan | Permintaan yang mendapati koneksi yang dipertahankannya sudah tertutup dikirim sekali lagi melalui koneksi baru | `app.scanning.transport` (`KeptConnections`) |
| Pembacaan oleh aplikasi web | Query yang gagal dicoba ulang sekali, kecuali bila jawabannya 4xx | `web/src/main.tsx` (`QueryClient`) |
| Analisis mendalam APK setelah crash | Satu percobaan lagi | `app.apk.pipeline` |

#### 8.3.6 Idempotensi dan eksklusivitas

- Antrean pemindaian, jadwal yang jatuh tempo, job APK, pengiriman notifikasi, dan pemeriksaan definisi otomatis yang jatuh tempo diklaim dengan `SELECT … FOR UPDATE SKIP LOCKED`; antrean pemindaian juga mengambil satu advisory lock agar dua eksekutor tidak sama-sama mengambil slot terakhir. Satu pemindaian berjalan per target pada satu waktu.
- Keputusan persetujuan atas satu rencana diambil satu per satu; usulan AI hanya dapat diputuskan sekali, dan persetujuan yang bersamaan menunggu sebuah lock.
- Penulisan audit diserialkan oleh advisory lock (§7.6.3).
- Pemeriksaan definisi, manual maupun otomatis, memegang advisory lock PostgreSQL tingkat sesi pada koneksinya sendiri.
- Unggahan bertahap hanya menerima potongan pada offset saat ini, sehingga potongan yang dikirim ulang tidak dapat diterapkan dua kali.
- Seeding administrator bersifat idempoten; mengimpor versi bundel v1 yang sama atau lebih lama ditolak sebagai downgrade, dan paket v2 yang lebih lama dari paket yang pernah dipasang ditolak; lisensi yang lebih lama tidak dapat menggantikan yang lebih baru.

#### 8.3.7 Basis data dan migrasi

Perubahan skema berupa migrasi Alembic (`api/alembic/versions/`, 40 migrasi pada commit `814d332`), yang diterapkan oleh perintah start kontainer API (`alembic upgrade head`). CI menerapkan semua migrasi lalu melakukan downgrade ke base pada setiap eksekusi (§8.5). Pencadangan dan pemulihan adalah prosedur operator (RS-AM §9.4, §9.5).

**Sumber:** `deploy/README.md` (Running scans in a separate worker, APK deep analysis), `compose.yaml` (layanan `worker`), `api/app/worker.py`, `api/app/main.py` (`_startup_sync`, `_shutdown`), `api/app/scanning/dispatch.py`, `api/app/scanning/monitor.py`, `api/app/scanning/killswitch.py`, `api/app/scanning/runner.py` (`recover_interrupted`), `api/app/scanning/schedules.py`, `api/app/sweeps.py`, `api/app/apk/pipeline.py`, `api/app/workdirs.py`, `api/app/notify.py`, `api/app/trackers/service.py`, `api/app/offline/agent.py`, `api/app/scanning/transport.py`, `api/app/staging.py`, `web/src/main.tsx`, `api/Dockerfile`, `.github/workflows/ci.yml`

### 8.4 Observabilitas

| Sinyal | Yang ditunjukkan | Akses |
|---|---|---|
| Log aplikasi | Baris teks biasa (`%(asctime)s %(levelname)s %(name)s %(message)s`) di standard error pada level `INFO` ke atas, dari logger di bawah `riftscope` (misalnya `riftscope.dispatch`, `riftscope.monitor`, `riftscope.notify`, `riftscope.updates`, `riftscope.worker`). Siklus hidup pemindaian dicatat pada level `INFO` | Log kontainer. API hanya menambahkan handler-nya bila server belum mengonfigurasi handler apa pun |
| `GET /api/health` | `{"status": "ok"}` setelah `SELECT 1` pada basis data; melewati kontrol admisi, sehingga tetap menjawab saat API jenuh | Tanpa proses masuk. `deploy/docker-compose.coolify.yml` memakainya sebagai healthcheck API; berkas compose root hanya memiliki healthcheck untuk `db` |
| `GET /api/system/scan-monitor` | Eksekutor dan kapan masing-masing terakhir melapor, antrean, setiap pemindaian yang berjalan beserta tahap dan aktivitas terakhirnya, hasil sehari terakhir, dan peringatan. Dengan `?strict=true` statusnya `503` selama ada peringatan `danger` (tidak ada eksekutor untuk pemindaian yang menunggu, atau eksekutor diam yang memegang pemindaian) | `scans:run`; dapat dipakai dengan token API oleh sistem pemantauan |
| `GET /api/system/scan-state` | Status kill switch, siapa yang mengubahnya, dan alasannya | `targets:read` |
| Catatan pemindaian | Per pemindaian: tahap beserta waktu dan hasilnya, kemajuan langsung (`scan_live_progress`), dan log permintaan (`scan_requests`), termasuk permintaan yang ditolak beserta alasannya | Halaman pemindaian dan API (`targets:read` dan izin pemindaian) |
| Log audit | Setiap tindakan yang relevan bagi keamanan (§7.6) dan verifikasi rantai | `audit:read` |
| Log pengiriman notifikasi | Percobaan, status, dan galat terakhir per pengiriman (`notification_deliveries`) | Administrator |
| Status pembaruan definisi | Waktu, pemicu, hasil, dan galat pemeriksaan terakhir; per paket: pemeriksaan, keberhasilan, dan penolakan terakhir (`definition_update_state`, `definition_package_status`) | **System → Licensing & Offline** |

RiftScope tidak menyediakan endpoint metrik dan tidak menulis log terstruktur (JSON) (`LIM-17`). Log disimpan oleh runtime kontainer; retensi dan penerusannya adalah tugas operator (RS-AM §9.2).

**Sumber:** `api/app/main.py` (`_startup_logging`), `api/app/worker.py` (`main`), `api/app/routers/health.py`, `api/app/admission.py` (`EXEMPT_PATHS`), `api/app/routers/system.py` (`scan_monitor`, `scan_state`), `api/app/scanning/monitor.py` (`snapshot`), `api/app/models.py` (`ScanExecutor`, `ScanLiveProgress`, `ScanRequest`, `DefinitionUpdateState`, `DefinitionPackageStatus`), `api/app/notify.py`, `api/app/offline/agent.py`, `compose.yaml`, `deploy/docker-compose.coolify.yml`

### 8.5 Penjaminan mutu dan CI

#### 8.5.1 Pipeline CI

`.github/workflows/ci.yml` berjalan pada setiap push ke `main`, pada setiap pull request, dan secara manual (`workflow_dispatch`). Workflow ini memiliki empat job:

| Job | Langkah, berurutan |
|---|---|
| `api` — API (lint, types, tests) | Layanan `postgres:16-alpine`. `uv sync`; **Ruff (lint)** `uv run ruff check .`; **Ruff (format)** `uv run ruff format --check .`; **Mypy** `uv run mypy app`; **Migrations round-trip** `uv run alembic upgrade head` lalu `uv run alembic downgrade base`; **PDF toolchain** (Playwright 1.49.1 dan Chromium, agar pengujian laporan merender PDF sungguhan); **Pytest** `uv run pytest -q` |
| `web` — Web (lint, types, tests, build) | pnpm 10, Node.js 22, `pnpm install --frozen-lockfile`; **ESLint** `pnpm lint`; **Typecheck** `pnpm exec tsc -b`; **Unit tests** `pnpm test` (Vitest); **Build** `pnpm build` |
| `compose` — Docker Compose smoke test | Membangun dan menjalankan stack root dengan rahasia yang dibangkitkan; menunggu hingga 120 s untuk `/api/health` melalui nginx; masuk sebagai administrator hasil seeding dan melakukan polling ke `/api/system/apk-engines` sampai MobSF dapat dijangkau serta jadx dan apktool tersedia; memeriksa bahwa layanan `worker` berjalan dan mencatat start-nya; mendekompilasi APK sungguhan yang dibangun oleh `.github/smoke-apk` di dalam worker; menjalankan pemindaian pasif ZAP sungguhan melalui proxy ruang lingkup yang tidak mengizinkan hal lain (`.github/smoke-zap`); menjalankan Nuclei sungguhan melalui adaptor RiftScope dan proxy ruang lingkup (`.github/smoke-nuclei`); membongkar stack |
| `airgapped-image` — Air-gapped API image starts without a network | Membangun `deploy/Dockerfile.api` dan menjalankannya dengan `--network none`, sambil memeriksa bahwa image berjalan sebagai uid 10001, bahwa `alembic` dan `uvicorn` dapat dijalankan, dan bahwa `create_app()` dapat dimuat |

#### 8.5.2 Pemeriksaan statis

- **Ruff** (`api/pyproject.toml`): panjang baris 100, target Python 3.12, rule set `E`, `F`, `I`, `B`, `UP`, `S`, dan `SIM` (`S` adalah rule set keamanan flake8-bandit), `B008` diabaikan; pengujian boleh memakai `assert` dan rahasia uji literal (`S101`, `S105`, `S106`).
- **Mypy**: Python 3.12, plugin pydantic, `strict_optional`, `warn_unused_ignores`, `ignore_missing_imports`.
- **TypeScript**: `strict: true` di `web/tsconfig.app.json` dan `web/tsconfig.node.json`; ESLint sesuai `web/eslint.config.js`.

#### 8.5.3 Inventaris pengujian

Pada commit `814d332`, `api/tests/` berisi 91 berkas Python: 85 modul pengujian dengan 1.728 fungsi pengujian, ditambah modul bantu (`conftest.py`, `apk_builder.py`, `defpack.py`, `pieces.py`, `tls_util.py`, `__init__.py`). Pengujian berjalan terhadap basis data PostgreSQL sungguhan (kontainer layanan di CI). Target berupa server tiruan (stub) lokal, dan integrasi diganti dengan tiruan (fake) (`app/trackers/base.py`: tidak ada pengujian yang berkomunikasi dengan pelacak sungguhan). `tests/test_entitlements.py` gagal bila ada rute yang mengubah status tanpa keputusan lisensi. Aplikasi web memiliki 49 berkas pengujian Vitest di bawah `web/src`.

#### 8.5.4 Yang tidak dicakup CI

CI tidak pernah menghubungi penyedia identitas, penyedia AI, pelacak isu, webhook obrolan, atau relai SMTP sungguhan, dan tidak pernah menjalankan dua worker sekaligus (`LIM-22`). CI tidak menjalankan pemindaian kerentanan dependensi maupun pemindaian image kontainer; ringkasan CI di README sendiri mencantumkan lebih sedikit langkah daripada yang dijalankan `ci.yml` (`OI-36`).

**Sumber:** `.github/workflows/ci.yml`, `.github/smoke-apk/`, `.github/smoke-zap/`, `.github/smoke-nuclei/`, `api/pyproject.toml`, `web/package.json`, `web/tsconfig.app.json`, `web/eslint.config.js`, `api/tests/`, `README.md` (Checks), `docs/REVIEW.md` (§3)

## 9. Keputusan desain

Setiap keputusan mencatat apa yang dinyatakan sumber. Bila sumber tidak mencatat alternatif, entri menyatakannya alih-alih mengarangnya.

### 9.1 DEC-01 Berkas lisensi bertanda tangan yang diverifikasi secara luring, tanpa server lisensi

**Konteks.** RiftScope berjalan on-premises dan dapat sepenuhnya terputus dari jaringan; hak penggunaan (entitlement) harus berfungsi tanpa jaringan. Tinjauan lisensi membandingkan berbagai satuan penagihan (meter) dan mensyaratkan masing-masing berfungsi dalam kondisi air-gapped: penagihan per pemindaian memerlukan pelaporan penggunaan, dan pemulihan basis data mengatur ulang penghitung.

**Keputusan.** Lisensi adalah dokumen JSON yang payload-nya ditandatangani dengan kunci Ed25519 milik vendor. Lisensi dipasang sebagai berkas `.riftlicense` atau ditempelkan sebagai kunci `RSK1-…` dan diverifikasi sepenuhnya secara luring (`SEC-34`). Lisensi dapat mewajibkan aktivasi: permintaan dari instalasi dikirim ke vendor, dan kunci aktivasi dari vendor mengikat lisensi ke instalasi tersebut, tanpa jaringan di kedua sisi. Tanpa lisensi yang berlaku, instalasi berjalan sebagai Community.

**Alternatif yang dipertimbangkan.** Server lisensi ditolak secara eksplisit ("never a license server", `deploy/README.md`). Penagihan per pemindaian ditolak karena tidak berfungsi dalam kondisi air-gapped. Aktivasi daring tersedia sebagai jalur opsional yang dimulai administrator dengan menekan **Activate online** (Aktivasi daring).

**Konsekuensi.** Tidak ada ketergantungan pada ketersediaan vendor. Pemunduran jam diatasi dengan penanda tanggal tertinggi (clock high-water mark), yang pada gilirannya tidak dapat diatur ulang dari UI (`LIM-11`). Kepercayaan bergantung pada image yang membawa kunci vendor (`DEC-09`, `LIM-23`).

**Sumber:** `deploy/README.md` (pendahuluan, §5), `docs/licensing.md` (§1, §4, §8), `docs/review-2026-11-12.md` (§5, "The model and why"), `README.md` (Licensing), `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/service.py`

### 9.2 DEC-02 Ruang lingkup ditegakkan di bawah AI dan engine

**Konteks.** Memindai sistem tanpa otorisasi melanggar hukum, dan invarian 4 (§2.3) mensyaratkan bahwa engine tidak dapat menjangkau apa pun yang tidak diizinkan ruang lingkup. Nuclei dan ZAP adalah program pihak lain dengan perilaku yang tidak dikendalikan RiftScope.

**Keputusan.** Satu kebijakan lalu lintas keluar yang murni dan deterministik (`app.scanning.policy`) memutuskan setiap koneksi: host, port, jendela otorisasi, dan setiap alamat hasil resolve. Pemeriksaan bawaan hanya mengirim melalui transport terbatas ruang lingkup, dan engine eksternal hanya melalui forward proxy per pemindaian; keduanya menanyakan kebijakan tersebut dan hanya terhubung ke alamat yang telah diperiksa (`SEC-15` sampai `SEC-18`). AI sama sekali tidak memiliki jalur jaringan ke target (`DEC-05`).

**Alternatif yang dipertimbangkan.** Sumber mencatat dua pelengkap, bukan pengganti: mengurung eksekutor pada lapisan jaringan sehingga hanya proxy yang dapat menjangkau jaringan (disarankan kepada operator, tidak disertakan), dan menerminasi TLS di proxy ruang lingkup dengan CA per eksekusi sehingga metode, path, dan anggaran juga ditegakkan di dalam tunnel HTTPS (diusulkan oleh tinjauan pemindai, belum dibangun).

**Konsekuensi.** Ruang lingkup tetap berlaku apa pun yang diusulkan perencana, engine, atau AI, dan kebijakan dapat diuji secara menyeluruh. Di dalam tunnel HTTPS, proxy hanya melihat host dan port (`LIM-02`); itulah alasan penyaring templat Nuclei ada. Firewall host tetap menjadi tanggung jawab operator (`LIM-03`).

**Sumber:** `README.md` (Non-negotiable invariants), `deploy/README.md` (Network posture), `api/app/scanning/policy.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `docs/review-2026-11-12.md` (§3.1, §5 "Still open"), `docs/scanner-review-2026-11-13.md` (§0, §5.5)

### 9.3 DEC-03 Pemindaian di proses worker terpisah, dikoordinasikan melalui basis data

**Konteks.** Bila API menjalankan pemindaian di thread-nya sendiri, me-restart API mengakhiri setiap pemindaian yang sedang berjalan.

**Keputusan.** Kedua mode didukung. `RS_SCAN_WORKER=embedded` (nilai bawaan, dipakai oleh berkas compose luring dan Coolify) menjalankan pemindaian di API. `RS_SCAN_WORKER=external` (`compose.yaml` root) membuat API hanya memasukkan pemindaian yang disetujui ke antrean; `python -m app.worker`, yang dibangun dari image yang sama, mengklaimnya dengan `SELECT … FOR UPDATE SKIP LOCKED`. Permintaan berhenti dan kill switch disampaikan melalui basis data, dan setiap eksekutor menulis heartbeat agar pemindaian milik eksekutor yang hilang dapat ditutup.

**Alternatif yang dipertimbangkan.** Eksekusi embedded adalah pilihan lainnya dan tetap menjadi bawaan. Sumber tidak mencatat bahwa message broker pernah dipertimbangkan; `app.scanning.dispatch` menyatakan bahwa semua yang dibutuhkan eksekutor ada di basis data, sehingga proses-proses tersebut tidak pernah berbagi memori.

**Konsekuensi.** Restart API tidak lagi mengakhiri pemindaian. Kill switch menjangkau pemindaian worker dalam satu interval polling, bukan pada permintaan berikutnya (`LIM-04`). Worker memerlukan `RS_SECRET_KEY` yang sama, volume konten bersama, dan jangkauan jaringan yang sama ke target. Uji ulang dan uji login tetap berjalan di API (`LIM-07`), dan pemindaian milik eksekutor yang hilang ditutup, bukan diambil alih (`LIM-27`).

**Sumber:** `deploy/README.md` (Running scans in a separate worker), `compose.yaml` (layanan `worker`), `api/app/worker.py`, `api/app/scanning/dispatch.py`, `api/app/scanning/monitor.py`, `api/app/config.py` (`scan_worker`)

### 9.4 DEC-04 MobSF diisolasi di jaringan internal

**Konteks.** MobSF adalah program tersendiri. MobSF tidak berada di belakang proxy ruang lingkup dan, bila memungkinkan, menghubungi host yang disebut sebuah aplikasi (pencarian reputasi dan geolokasi, pemeriksaan `assetlinks.json` untuk App Link, Play Store).

**Keputusan.** MobSF berjalan sebagai `C-04 mobsf` di jaringan `mobsf`, yang bersifat `internal: true`; hanya `C-02 api` dan `C-03 worker` yang terpasang ke jaringan itu, dengan kunci dari `RS_MOBSF_API_KEY`. Pencarian domain dinonaktifkan (`MOBSF_DOMAIN_MALWARE_SCAN=0`), dan RiftScope menghapus setiap pemindaian dari MobSF setelah membaca laporannya. Tahap ini opsional: bila `RS_MOBSF_URL` kosong, tahap ini nonaktif dan tidak ada yang dikirim.

**Alternatif yang dipertimbangkan.** Tidak ada yang tercatat selain membiarkan tahap ini nonaktif, atau menyimpan pemindaian di MobSF untuk UI-nya sendiri (`RS_MOBSF_KEEP_SCANS=true`).

**Konsekuensi.** MobSF dapat dijangkau tetapi tidak dapat menjangkau keluar. Platform yang memasang jaringannya sendiri ke setiap layanan merusak isolasi tersebut; berkas Coolify hanya memuat MobSF sebagai blok yang dikomentari. Isolasi ini tidak memiliki pengujian otomatis (`OI-24`) dan image-nya tidak di-pin (`LIM-16`).

**Sumber:** `compose.yaml` (layanan `mobsf`, `networks`), `deploy/docker-compose.coolify.yml`, `deploy/README.md` (APK deep analysis), `api/app/apk/mobsf.py`, `api/app/config.py`

### 9.5 DEC-05 AI mengusulkan, seseorang menyetujui, engine deterministik bertindak

**Konteks.** Invarian 2 (§2.3). Model yang di-hosting adalah layanan eksternal, dan konten target dapat membawa injeksi prompt.

**Keputusan.** Lapisan AI hanya menghasilkan usulan yang disimpan. Menerapkan usulan memerlukan `ai:approve` dan seseorang yang sudah masuk (`SEC-11`, `SEC-30`). Rencana pemindaian yang disetujui menjadi pemindaian yang tetap menunggu persetujuan manusia sebelum berjalan. Masukan ke setiap provider diredaksi dan dibersihkan dari kredensial tersimpan (`SEC-29`), dan data tidak tepercaya dipagari dengan nonce per panggilan. Modenya adalah `heuristic` (pengusul deterministik bawaan, sekaligus nilai bawaan), `self_hosted`, `anthropic` (ditolak bila `RS_AIR_GAPPED=true`), dan `disabled`.

**Alternatif yang dipertimbangkan.** Konfigurasi mencatat pilihan nilai bawaan: pengusul bawaan tidak memerlukan model eksternal dan tidak melakukan panggilan jaringan, "a safe air-gapped default"; mode yang didukung model adalah pilihan.

**Konsekuensi.** AI tidak dapat mengirim lalu lintas atau mengubah data tanpa keterlibatan seseorang, dan keselamatan tidak bergantung pada kepatuhan model terhadap prompt-nya. Model yang di-hosting hanya meninjau kode APK hasil dekompilasi bila `RS_APK_REVIEW_HOSTED=true`. Kualitas usulan bergantung pada mode yang dikonfigurasi.

**Sumber:** `README.md` (Non-negotiable invariants), `api/app/config.py` (lapisan AI), `api/app/ai/service.py`, `api/app/ai/agents/planner.py`, `api/app/ai/prompts.py`, `api/app/ai/redaction.py`, `api/app/ai/providers/__init__.py`, `api/app/routers/ai.py`

### 9.6 DEC-06 Non-destruktif secara bawaan, dengan otorisasi destruktif dua kunci

**Konteks.** Invarian 3 (§2.3). Teknik yang mengubah data dan brute force memerlukan otorisasi tertulis yang eksplisit dan terpisah untuk setiap proyek.

**Keputusan.** Transport pemindaian dan proxy keluar hanya mengizinkan `GET`, `HEAD`, dan `OPTIONS`, kecuali proyek memiliki izin destruktif dan pemindaian telah memilih opt-in (`SEC-19`). Izin tersebut memerlukan manajer, seorang manusia, dan RoE bertanda tangan yang lengkap, serta ditegakkan oleh constraint basis data. Fungsi pemeriksaan destruktif dirilis sebagai stub kosong; sebuah penerapan mengisi persis apa yang diizinkan RoE-nya, dan sampai saat itu rencana menyatakan bahwa kelas tersebut "not implemented in this build — nothing was sent".

**Alternatif yang dipertimbangkan.** Menyertakan payload eksploit yang siap pakai ditolak: "each project authorizes a specific, written set of techniques" (`app.scanning.destructive`).

**Konsekuensi.** Pemindaian destruktif pada build ini tidak mengirim lalu lintas destruktif (`LIM-01`). Login ke target boleh memakai metode yang mengubah status pada pemindaian apa pun, karena login telah diotorisasi; login tetap melewati setiap pemeriksaan ruang lingkup. Templat Nuclei dengan metode tidak aman ditahan kecuali kedua kunci tersedia.

**Sumber:** `README.md` (Non-negotiable invariants), `api/app/scanning/destructive.py`, `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `api/app/routers/projects.py` (`authorize_destructive`), `api/app/models.py`, `api/app/scanning/dispatch.py`

### 9.7 DEC-07 Definisi yang mengutamakan luring; pembaruan daring hanya atas pilihan administrator

**Konteks.** Instalasi dapat bersifat air-gapped, dan konten deteksi berubah lebih sering daripada kode. Dokumen persyaratan definisi mengadopsi "model antivirus" (engine dan definisi dirilis terpisah; definisi adalah data, tidak pernah kode) dan menyebut pembaruan konten yang cacat yang membuat jutaan mesin crash sebagai alasan mengapa rilis yang buruk harus dapat ditangkap dan ditarik.

**Keputusan.** Definisi tiba sebagai bundel bertanda tangan yang diimpor administrator (`SEC-35`). Instalasi yang dapat menjangkau Update Server melakukan pemeriksaan saat administrator menekan **Check for updates** (Periksa pembaruan), dan secara terjadwal (setiap 6 jam secara bawaan) hanya setelah administrator mengaktifkan pembaruan otomatis. Instalasi yang air-gapped atau tidak dikonfigurasi tetap nonaktif apa pun pilihannya. Definisi memilih di antara hal yang sudah dilakukan engine; paket yang ditolak tidak mengubah apa pun; langganan pembaruan yang berakhir membekukan definisi, bukan menghapusnya.

**Alternatif yang dipertimbangkan.** Keputusan D2 dalam dokumen persyaratan merekomendasikan `manual` sampai administrator mengaktifkan `automatic`, dan `off` untuk instalasi air-gapped; kode mengikutinya. Pembaruan otomatis sebagai bawaan tidak dipilih.

**Konsekuensi.** RiftScope tidak pernah menghubungi vendor kecuali administrator memintanya. Kemutakhiran konten bergantung pada operator. Rollback dan pinning oleh administrator, asal-usul definisi pada pemindaian, dan peran kunci yang terpisah belum dibangun (`LIM-28`, `LIM-29`, `LIM-32`).

**Sumber:** `deploy/README.md` (pendahuluan, §6), `api/app/offline/agent.py`, `api/app/offline/packages.py`, `api/app/offline/defs.py`, `api/app/offline/bundle.py`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§2, §12, §13)

### 9.8 DEC-08 RBAC di sisi server dengan cermin frontend yang hanya-baca

**Konteks.** Keputusan izin harus berlaku untuk klien API dan pipeline, bukan hanya untuk aplikasi web.

**Keputusan.** Matriks peran ke izin berada di satu modul (`app.rbac`) dan ditegakkan di server, sebagian besar melalui dependency `require` pada setiap rute (§7.3.2). Aplikasi web menerima daftar izin pengguna dari `/api/auth/me` dan hanya memakainya untuk menyembunyikan hal yang tidak dapat dilakukan pengguna. Pembatasan per organisasi (`SEC-09`) dan rute khusus manusia (`SEC-11`) menambah lapisan di atasnya.

**Alternatif yang dipertimbangkan.** Tidak ada yang tercatat. `app.rbac` menyatakan maksudnya: menyimpan matriks di satu tempat agar dapat ditinjau di sana dan dicerminkan, secara hanya-baca, oleh frontend.

**Konsekuensi.** Satu titik tinjauan, dan UI tidak pernah dapat memberi izin apa pun. Peran tidak dapat dikonfigurasi: mengubah apa yang boleh dilakukan sebuah peran adalah perubahan kode, dan RS-AM §6 harus mengikuti `rbac.py`.

**Sumber:** `api/app/rbac.py`, `api/app/deps.py`, `api/app/serializers.py` (`me_out`), `web/src/routes/ProtectedRoute.tsx`, `web/src/lib/nav.ts`, `README.md` (Authentication & authorization)

### 9.9 DEC-09 Akar kepercayaan vendor dikunci oleh build, bukan oleh konfigurasi

**Konteks.** Tinjauan 12 November (temuan L2) menunjukkan bahwa akar kepercayaan saat itu adalah variabel lingkungan `RS_VENDOR_PUBLIC_KEY`, bahwa berkas compose root memakai mode pengembangan sebagai bawaan, yang memercayai kunci pengembangan, dan bahwa pasangan privat kunci pengembangan ada di repositori, sehingga lisensi yang ditandatangani dengannya lolos verifikasi sebagai lisensi tanpa batas.

**Keputusan.** Kunci publik di bawah `api/vendor-keys/` ikut terbawa bersama image dan, bila ada, menjadi satu-satunya akar kepercayaan. `RS_VENDOR_PUBLIC_KEY` hanya dipakai bila tidak ada kunci bawaan. Kunci pengembangan memerlukan `RS_TRUST_DEV_VENDOR_KEY=true` di lingkungan pengembangan, dan produksi menolak mulai dengannya (`SEC-33`).

**Alternatif yang dipertimbangkan.** Desain sebelumnya (konfigurasi sebagai akar kepercayaan, yang hanya diperiksa agar "bukan kunci pengembangan") telah diganti.

**Konsekuensi.** Sebuah instalasi tidak dapat diarahkan ke kunci miliknya sendiri. Image rilis wajib membawa kunci vendor (`LIM-23`). Kunci dirotasi dengan menyertakan kunci kedua di samping kunci pertama. Build dari kode sumber selalu dapat diubah; pembaruan bertanda tangan dan distribusi image adalah kontrol yang benar-benar efektif (tinjauan §5).

**Sumber:** `api/app/offline/trust.py`, `deploy/README.md` (Which key is trusted, §8), `docs/review-2026-11-12.md` (§5, L2 dan "Still open")

### 9.10 DEC-10 Sesi bertanda tangan tanpa status (stateless) yang dicabut melalui versi per pengguna

**Konteks.** Sesi harus berakhir saat keluar dan setiap kali akses pengguna berubah.

**Keputusan.** Sesi adalah JWT bertanda tangan dalam cookie `HttpOnly` yang membawa `session_version` milik pengguna; tidak ada tabel sesi. Menaikkan versi tersebut mencabut semua sesi pengguna (`SEC-03`, `SEC-04`).

**Alternatif yang dipertimbangkan.** Tidak ada yang tercatat. Handler keluar mencatat kompromi yang dibuat: tanpa catatan per sesi, mencabut satu sesi berarti mencabut semua sesi pengguna.

**Konsekuensi.** Keluar mengakhiri sesi pengguna di semua perangkat. Setiap permintaan membaca baris pengguna, sehingga perubahan peran dan status aktif juga langsung berlaku. Merotasi `RS_SECRET_KEY` mengakhiri setiap sesi.

**Sumber:** `api/app/security.py`, `api/app/sessions.py`, `api/app/deps.py` (`get_current_user`), `api/app/routers/auth.py` (`logout`)

### 9.11 DEC-11 Kontrol admisi sebagai pengganti konkurensi tanpa batas

**Konteks.** Uji beban menunjukkan API macet alih-alih melambat: setiap permintaan memegang salah satu dari 15 koneksi basis data sambil menunggu salah satu dari 40 thread, dan mulai dari 64 permintaan ringan yang bersamaan tidak ada yang bergerak sampai timeout 30 detik terpicu, termasuk pemeriksaan kesehatan.

**Keputusan.** Sebuah middleware ASGI mengizinkan sejumlah terbatas permintaan masuk (di bawah pool thread maupun pool koneksi), mengantrekan sisanya di event loop, menjawab `503` dengan `Retry-After` setelah `RS_REQUEST_QUEUE_SECONDS`, mengecualikan `/api/health`, dan API menolak mulai dengan batas yang tidak muat di dalam pool (`SEC-24`). Daftar-daftar besar dibagi per halaman di sisi server pada waktu yang sama.

**Alternatif yang dipertimbangkan.** Tercatat dalam laporan uji beban: pool yang lebih besar berisi 50 koneksi hanya memindahkan titik macetnya; `uvicorn --limit-concurrency 12` menghilangkannya dengan langsung menolak kelebihan permintaan (hanya diuji pada Update Server). Laporan menyebut tidak memegang koneksi basis data selama perpindahan antar-thread sebagai perbaikan yang bertahan.

**Konsekuensi.** Kelebihan beban menghasilkan jawaban `503` dan pemeriksaan kesehatan yang tetap responsif, bukan kemacetan (§8.1). Throughput per proses tetap terbatas pada satu inti CPU (`LIM-18`).

**Sumber:** `api/app/admission.py`, `api/app/config.py` (`capacity_problem`), `docs/load-test-2026-11-13.md` (§1, §3.1, §4, §8), `deploy/README.md` (Capacity of the API process)

### 9.12 DEC-12 Log audit berantai hash dan hanya-tambah (append-only) di basis data aplikasi

**Konteks.** Keputusan otorisasi, persetujuan, dan pemberian izin harus dapat dipertanggungjawabkan, dan catatannya harus tahan terhadap pengubahan diam-diam.

**Keputusan.** Entri audit ditulis dalam transaksi PostgreSQL yang sama dengan perubahan yang dicatatnya, dirantai dengan SHA-256 di bawah advisory lock, dilindungi trigger hanya-tambah, dan dapat diverifikasi melalui `/api/audit/verify` (`SEC-36`).

**Alternatif yang dipertimbangkan.** Tidak ada yang tercatat. Untuk penandatanganan dengan kunci vendor, `deploy/README.md` §8 menyarankan jejak audit terpisah di KMS atau HSM milik vendor.

**Konsekuensi.** Sebuah entri ada tepat ketika perubahannya di-commit. Waktu verifikasi bertambah seiring pertumbuhan log (§8.1). Rantai tidak memiliki kunci maupun jangkar eksternal (`LIM-15`, `OI-21`), dan tidak ada jalur retensi atau pemangkasan.

**Sumber:** `api/app/audit.py`, `api/app/routers/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `deploy/README.md` (§8), `docs/load-test-2026-11-13.md` (§3.3)

### 9.13 DEC-13 Status lisensi tidak pernah membatasi kontrol keselamatan atau proses masuk

**Konteks.** Lisensi yang kedaluwarsa atau tidak ada tidak boleh membuat asesmen menjadi tidak aman atau mengunci orang di luar sistem. Sebelum tinjauan 12 November, tidak memiliki lisensi berarti tidak ada batas sama sekali (temuan L1).

**Keputusan.** Gerbang otorisasi, verifikasi kepemilikan, RoE, penegakan ruang lingkup, kill switch, Stop, pencabutan verifikasi, dan log audit bekerja sama di setiap edisi dan status lisensi; proses masuk tidak pernah dibatasi; batas menghentikan pekerjaan baru, tidak pernah apa yang sudah ada; tidak ada variabel lingkungan yang mematikan penegakan; tanpa lisensi yang berlaku, instalasi berjalan sebagai Community. Pekerjaan yang dibatasi lisensi diperiksa saat diminta dan sekali lagi saat pekerjaan yang ditunda dimulai (persetujuan, dispatch, jadwal, uji ulang).

**Alternatif yang dipertimbangkan.** Perilaku sebelumnya (tanpa lisensi, tanpa batas) digantikan oleh edisi Community.

**Konsekuensi.** Keselamatan dan lisensi tidak saling bergantung, dan `tests/test_entitlements.py` gagal bila ada rute yang mengubah status tanpa keputusan lisensi.

**Sumber:** `docs/licensing.md` (§1 Principles), `README.md` (Licensing), `api/app/entitlements.py`, `api/app/scanning/dispatch.py` (`_start_refusal`), `docs/review-2026-11-12.md` (§5, L1)

## 10. Keterbatasan yang diketahui dan pekerjaan terencana

Setiap entri telah diperiksa terhadap kode pada commit `814d332`. Bila sebuah dokumen tinjauan mencantumkan keterbatasan yang sejak itu telah dihilangkan dari kode, entri tersebut tidak dimasukkan dan pernyataan yang usang dicatat di Lampiran C. LIM-19 diselesaikan kemudian, oleh `4a246de` dan `8dd5ece`; entri ini tetap ada di tabel dengan tanda terselesaikan, agar rujukan kepadanya tetap dapat ditelusuri. Butir di §10.2 tidak tersedia di versi ini dan tidak boleh muncul dalam prosedur.

### 10.1 Keterbatasan build yang didokumentasikan

| LIM-NN | Keterbatasan atau butir yang direncanakan | Dampak | Status | Sumber |
|---|---|---|---|---|
| LIM-01 | Keempat kelas pemeriksaan destruktif (injeksi SQL aktif, brute force, injeksi perintah, penyalahgunaan unggahan berkas) masih berupa stub | Pemindaian destruktif tidak mengirim lalu lintas destruktif dan tidak menghasilkan temuan untuk kelas-kelas tersebut; rencana dan linimasa menyatakannya | Sesuai build, disengaja (`DEC-06`) | `api/app/scanning/destructive.py`, `api/tests/test_destructive.py` |
| LIM-02 | Di dalam tunnel `CONNECT` HTTPS, proxy keluar hanya menegakkan host, port, jendela waktu, dan alamat, tidak menegakkan metode, path yang dikecualikan, atau anggaran permintaan | Path target yang dikecualikan tidak mengikat Nuclei atau ZAP melalui HTTPS; sebagai gantinya, templat Nuclei dengan metode tidak aman ditahan oleh penyaring templat | Sesuai build | `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `docs/REVIEW.md` (§3) |
| LIM-03 | Tidak ada pengurungan eksekutor pemindaian pada lapisan jaringan yang disertakan | Bila sebuah engine membuka koneksi di luar proxy, hanya firewall host yang akan menghentikannya; operator harus menyediakannya | Sesuai build; disarankan kepada operator | `deploy/README.md` (Network posture), `docs/review-2026-11-12.md` (§5 "Still open") |
| LIM-04 | Kill switch dan Stop menjangkau pemindaian yang dijalankan worker eksternal dalam satu interval polling, bukan pada permintaan berikutnya | Lalu lintas lanjutan selama paling lama `RS_SCAN_POLL_SECONDS` (bawaan 2 s) setelah penghentian | Sesuai build | `api/app/scanning/killswitch.py`, `deploy/README.md` (Running scans in a separate worker) |
| LIM-05 | Temuan disimpan saat eksekusi berakhir, bukan per tahap | Eksekutor yang dimatikan paksa kehilangan temuan dari pemindaian yang sedang dijalankannya; log permintaan dan tahap yang tercatat tetap ada | Sesuai build | `deploy/README.md`, `docs/scanner-review-2026-11-13.md` (§0) |
| LIM-06 | Batas laju per target berlaku per proses | API (uji ulang, uji login) dan setiap worker mengatur laju terhadap target secara terpisah; Nuclei dan ZAP mengatur lajunya sendiri | Sesuai build | `api/app/scanning/target_rate.py` |
| LIM-07 | Uji ulang, uji login, dan pemeriksaan kepemilikan berjalan di proses API, juga ketika worker eksternal menjalankan pemindaian | Kontainer API juga mengirim lalu lintas ke target dan memerlukan izin firewall yang sama; uji ulang yang sedang berlangsung berakhir saat API di-restart | Sesuai build (`OI-28`) | `api/app/routers/findings.py` (thread uji ulang), `api/app/scanning/retest.py`, `api/app/routers/targets.py` |
| LIM-08 | Jadwal hanya dalam UTC | Operator mengonversi waktu lokal secara manual | Sesuai build | `api/app/scanning/schedules.py`, `docs/REVIEW.md` (§3) |
| LIM-09 | Crawl membaca tautan dari HTML, `robots.txt`, dan sitemap, serta tidak mengeksekusi JavaScript | Halaman yang hanya dapat dijangkau melalui skrip tidak di-crawl | Sesuai build | `api/app/scanning/crawl.py` |
| LIM-10 | Penerimaan risiko dan aturan positif palsu kedaluwarsa melalui sweep per jam | Penerimaan atau aturan yang sudah kedaluwarsa tetap berlaku hingga satu jam | Sesuai build | `api/app/sweeps.py`, `docs/REVIEW.md` (§3) |
| LIM-11 | Penanda tanggal tertinggi jam lisensi (clock high-water mark) tidak dapat diatur ulang dari UI | Jam yang pernah melompat maju karena kesalahan tetap mengikat sampai `system_state.clock_high_water` dikosongkan di basis data | Sesuai build | `api/app/offline/service.py`, `docs/REVIEW.md` (§3) |
| LIM-12 | Rotasi `RS_SECRET_KEY` tidak memiliki jalur enkripsi ulang | Semua sesi berakhir; kredensial target, rahasia webhook, dan token pelacak yang tersimpan harus dimasukkan ulang; instalasi mendaftar lagi ke Update Server | Sesuai build | `api/app/crypto.py`, `api/app/offline/online.py` |
| LIM-13 | Di belakang proxy HTTP keluar, koneksi dikirim berdasarkan nama host dan tidak dapat disematkan ke alamat yang telah diperiksa; pemeriksaan TLS tidak dapat dijalankan | Perlindungan terhadap DNS rebinding bergantung pada proxy keluar tersebut; temuan TLS dilaporkan sebagai belum selesai | Sesuai build | `api/app/scanning/transport.py` (`_outbound_proxy_applies`), `api/app/outbound.py` |
| LIM-14 | Alamat klien dalam audit adalah alamat tempat nginx menerima koneksi | Di belakang proxy kedua di depan nginx, setiap alamat audit adalah alamat proxy tersebut, kecuali nginx dikonfigurasi dengan `set_real_ip_from` (konfigurasi yang disertakan tidak demikian) | Sesuai build | `api/app/deps.py` (`client_ip`), `deploy/nginx.conf`, `docs/REVIEW.md` (§3) |
| LIM-15 | Rantai audit tidak memakai kunci dan tidak ditambatkan di luar basis data | Penyerang dengan akses basis data milik pemilik skema dapat menulis ulang log tanpa terdeteksi | Sesuai build (`OI-21`) | `api/app/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py` |
| LIM-16 | Unduhan jadx dan apktool tidak diverifikasi checksum-nya saat build; image MobSF ditarik sebagai `latest` | Integritas rantai pasok komponen-komponen tersebut bergantung pada sumber unduhan | Sesuai build (`OI-26`) | `api/Dockerfile`, `deploy/Dockerfile.api`, `compose.yaml`, `docs/scanner-review-2026-11-13.md` (§0) |
| LIM-17 | Tidak ada endpoint metrik dan tidak ada log terstruktur | Pemantauan memakai `/api/health`, `/api/system/scan-monitor`, dan log teks biasa | Sesuai build | `api/app/main.py`, `api/app/routers/health.py` |
| LIM-18 | Satu proses API memakai satu inti CPU | Di atas sekitar 300 pengguna bersamaan, diperlukan lebih banyak kontainer API, dengan `RS_BACKGROUND_JOBS=false` pada semua kontainer kecuali satu | Sesuai build | `docs/load-test-2026-11-13.md` (§8), `deploy/README.md` (Capacity of the API process) |
| LIM-19 | Menonaktifkan pengguna tidak mencabut token API-nya | Mengaktifkan kembali pengguna membuat setiap token yang belum kedaluwarsa dan belum dicabut berfungsi lagi | Terselesaikan: `4a246de` mencabut token saat penonaktifan, dan `8dd5ece` saat pengaktifan kembali untuk token yang tersisa dari sebelumnya (`OI-20`) | `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`authenticate`, `revoke_all`) |
| LIM-20 | Token API penuh (bukan baca-saja) milik `Admin` dapat mengubah konfigurasi yang bukan persetujuan atau pemberian izin | Token Admin yang bocor dapat, misalnya, mengubah konfigurasi pemindaian atau kanal notifikasi | Sesuai build | `api/app/deps.py` (`require_human`), `docs/REVIEW.md` (§3) |
| LIM-21 | Paket definisi `remediation-kb` dan `taxonomy` ditolak sebagai `unsupported`, sedangkan kind `PageSignatureSet`, `CheckCatalog`, `SecretPatternSet`, dan `LibrarySignatureSet` dikenali tetapi tidak dibaca | Hal yang dijelaskannya masih tertanam dalam kode; paket yang membawa kind tersebut tetap terpasang, dan hasil impor menyebutnya sebagai tidak dibaca | Sesuai build | `api/app/offline/packages.py` (`SUPPORTED`), `api/app/offline/defs.py` |
| LIM-22 | Integrasi belum diuji terhadap layanan sungguhan: sinkronisasi Jira dan GitHub, SMTP dengan TLS implisit (port 465), penyedia AI, OIDC terhadap penyedia identitas, dua worker sekaligus | Perilaku terhadap layanan tersebut hanya bersandar pada dokumentasi dan tiruan (fake) | Celah verifikasi yang masih terbuka | `docs/REVIEW.md` (§3), `.github/workflows/ci.yml` |
| LIM-23 | `api/vendor-keys/` tidak berisi kunci pada commit `814d332` | Image yang dibangun dari tree ini hanya memercayai `RS_VENDOR_PUBLIC_KEY`, atau tidak ada sama sekali (Community); image rilis harus menambahkan kunci vendor | Langkah rilis | `api/vendor-keys/README.md`, `api/app/offline/trust.py`, `docs/review-2026-11-12.md` (§5 "Still open") |
| LIM-24 | `compose.yaml` root memakai `development` sebagai nilai bawaan `RS_ENV` | Pemeriksaan produksi atas kunci rahasia dan kunci vendor hanya berlaku bila operator mengatur `RS_ENV`; berkas luring dan Coolify mengatur `production` | Sesuai build | `compose.yaml`, `api/app/config.py` (`is_development`) |
| LIM-25 | Dalam mode embedded (nilai bawaan, serta berkas luring dan Coolify), me-restart API mengakhiri pemindaian yang sedang berjalan | Pemindaian tersebut ditandai gagal (terputus) saat start berikutnya; pemindaian dalam antrean dipertahankan | Sesuai build (`DEC-03`) | `deploy/README.md` (Running scans in a separate worker), `api/app/main.py` (`_startup_sync`) |
| LIM-26 | Unggahan dokumen dibaca utuh ke memori dan tipenya ditentukan oleh `Content-Type` yang dideklarasikan | Hingga 16 MB per unggahan di memori (batas permintaan di §7.4.1; batas berkas 15 MB diperiksa setelah pembacaan); isi berkas tidak diperiksa terhadap tipe yang dideklarasikannya | Sesuai build (`OI-33`) | `api/app/documents.py`, `docs/REVIEW.md` (§3) |
| LIM-27 | Pemindaian berjalan milik eksekutor yang hilang ditutup, bukan diambil alih oleh eksekutor lain | Pemindaian harus direncanakan dan disetujui ulang | Sesuai build | `api/app/scanning/monitor.py`, `docs/REVIEW.md` (§3, "Not started") |

**Sumber:** sebagaimana tercantum per baris

### 10.2 Pekerjaan yang direncanakan atau diusulkan (tidak ada di versi ini)

| LIM-NN | Keterbatasan atau butir yang direncanakan | Dampak | Status | Sumber |
|---|---|---|---|---|
| LIM-28 | Rollback dan pinning rilis definisi oleh administrator (persyaratan ACT-06, UPD-10) | Pencabutan oleh vendor beralih ke rilis tersimpan terbaru, tetapi administrator tidak dapat memilih rilis | Direncanakan: rollback di Fase 1, pinning di Fase 3 | `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§12), `api/app/offline/packages.py` |
| LIM-29 | Asal-usul (provenance) definisi pada pemindaian, analisis APK, temuan, dan laporan (AUD-02, UI-04) | Temuan tidak mencatat rilis definisi mana yang menghasilkannya | Direncanakan: sisa Fase 1 | Persyaratan §12 (catatan status), `api/app/models.py` |
| LIM-30 | Kesinambungan temuan di sepanjang pembaruan definisi (persyaratan §7.10) | Belum dijamin oleh mekanisme khusus | Direncanakan: sisa Fase 1 | Persyaratan §12 (catatan status) |
| LIM-31 | Delta, peluncuran bertahap dengan jeda otomatis, jalur rilis mendesak, dan mode persetujuan untuk pembaruan definisi | Setiap pembaruan berupa paket penuh; setiap instalasi yang memenuhi syarat menerima rilis sekaligus | Direncanakan: Fase 3 | Persyaratan §12; `UpdateServer/README.md` ("Not built yet") |
| LIM-32 | Peran kunci dan daftar kunci terpisah untuk paket definisi (PKG-09); kunci yang dipegang KMS di Update Server | Paket v2 diverifikasi terhadap kunci vendor yang sama dengan lisensi | Direncanakan: Fase 3 | Persyaratan §12; `UpdateServer/README.md` ("Not built yet"); `api/app/offline/packages.py` |
| LIM-33 | Penyerapan CVE otomatis (NVD, CVE List, OSV) di Update Server | Paket `cve-db` dibangun dari record yang diunggah; kemutakhirannya bergantung pada proses vendor | Direncanakan (Update Server) | `UpdateServer/README.md` ("Not built yet") |
| LIM-34 | Pengayaan KEV dan EPSS, pencocokan ulang bukti tersimpan, mirror on-premises | Tidak tersedia | Direncanakan: Fase 4 | Persyaratan §12 |
| LIM-35 | Zona waktu untuk jadwal; UI untuk menguji koneksi pelacak | Lihat `LIM-08`; pengaturan pelacak baru terverifikasi saat dipakai | Belum dimulai | `docs/REVIEW.md` (§3, "Not started") |
| LIM-36 | Terminasi TLS di proxy ruang lingkup dengan CA per eksekusi; crawl yang merender JavaScript | Akan menutup `LIM-02` dan `LIM-09` | Diusulkan oleh tinjauan pemindai; belum dijadwalkan | `docs/scanner-review-2026-11-13.md` (§0, §5.5) |
| LIM-37 | Fixture yang disertakan dalam paket definisi tidak dijalankan sebelum paket diaktifkan (persyaratan DEF-10, ACT-02, AC-08) | Paket yang dapat diurai tetapi memuat aturan yang salah tetap terpasang; pengaman yang tersisa adalah pipeline vendor dan pencabutan | Direncanakan: sisa Fase 1 | `api/app/offline/defs.py` (`_yaml_files`), `api/app/offline/packages.py` (`_validate`), Persyaratan §12 (catatan status) |
| LIM-38 | Tidak ada status definisi untuk setiap pengguna, dan tidak ada notifikasi tentang definisi atau tanggal lisensi (persyaratan UPD-06, UI-02, AUD-04, LIC-08) | Tidak ada status Out of date atau Frozen, dan tidak ada badge atau banner di luar halaman **Licensing & Offline** yang khusus Admin; pembaruan yang gagal, pencabutan, keusangan, dan berakhirnya langganan tidak dinotifikasikan | Direncanakan: UI status di Fase 1, pengingat kedaluwarsa di Fase 3 | `api/app/notify.py` (`EVENTS`), `web/src/features/licensing/LicenseBanner.tsx`, Persyaratan §12 |
| LIM-39 | Teks dalam definisi dibaca dalam satu bahasa: field bahasa Inggris dan Bahasa Indonesia dari persyaratan DEF-08 diabaikan | Teks vendor dibaca dalam satu bahasa; terjemahan laporan masih berasal dari kode | Belum dibangun; tidak ada fase yang disebut di persyaratan §12 | `api/app/offline/defs.py` (`_header_rules`), `api/app/reporting/i18n.py` |
| LIM-40 | RiftScope tidak membaca sinyal apa pun bahwa engine-nya berada di luar jendela dukungan vendor, dan tidak menampilkannya (persyaratan PKG-07) | Instalasi di luar jendela tersebut tidak diberi tahu mengapa tidak ada definisi baru yang datang | Belum dibangun; tidak ada fase yang disebut di persyaratan §12 | `api/app/offline/updates.py` (`read_catalog`), Persyaratan §13 (D14) |
| LIM-41 | Tidak ada batas bandwidth dan tidak ada jendela unduhan untuk unduhan definisi (persyaratan UPD-11) | Hanya anggaran waktu yang membatasi sebuah pemeriksaan: 240 detik untuk pemeriksaan manual, 30 menit untuk pemeriksaan otomatis | Belum dibangun; tidak ada fase yang disebut di persyaratan §12 | `api/app/offline/updates.py` (`DOWNLOAD_BUDGET_SECONDS`), `api/app/offline/agent.py` (`AUTOMATIC_BUDGET_SECONDS`) |
| LIM-42 | RiftScope tidak mengekspor berkas status (ID lisensi, versi terpasang, versi engine) yang dapat dipakai untuk membangun bundel delta (persyaratan OFF-04) | Bundel untuk instalasi air-gapped membawa paket penuh; bundel delta juga memerlukan delta (`LIM-31`) | Belum dibangun; tidak ada fase yang disebut di persyaratan §12 | `api/app/routers/offline.py`, Persyaratan §7.7 |

**Sumber:** sebagaimana tercantum per baris

## Lampiran A. Matriks ketertelusuran persyaratan

Lampiran ini menelusuri persyaratan RiftScope untuk layanan definisi dan pembaruan ke desain dalam dokumen ini, ke kode pada build yang didokumentasikan, dan ke pengujian otomatis. Lampiran ini mencakup setiap ID di §7 dokumen persyaratan (76 ID), persyaratan nonfungsional NFR-01 sampai NFR-08, skenario penerimaan AC-01 sampai AC-16, dan keempat invarian produk yang tidak dapat ditawar.

### A.1 Metode

#### A.1.1 Sumber

| Sumber | Lokasi | Digunakan untuk |
|---|---|---|
| Dokumen persyaratan | `UpdateServer/docs/requirements/scan-definitions-and-updates.md`, versi 0.2 (2026-11-12) | §7 (76 ID persyaratan RiftScope), §9 (NFR-01 sampai NFR-08), §10 (AC-01 sampai AC-16). §3, §11, §13, dan Lampiran A sampai E dibaca untuk konteks. |
| Invarian produk | `README.md`, bagian "Non-negotiable invariants" | A.2 |
| Kode | `api/app/` dan `web/src/` pada commit RiftScope `814d332` (2026-11-14) | Status dan bukti implementasi |
| Pengujian | `api/tests/` dan berkas Vitest di bawah `web/src/` pada commit `814d332` | Bukti verifikasi |
| Kontrak lisensi | `docs/licensing.md` | Model edisi yang, menurut catatan §13 dokumen persyaratan, kini menentukan D1, D6, dan kedaluwarsa lisensi |

Dokumen persyaratan identik pada commit Update Server `67bec1e` dan pada head checkout Update Server lokal: `git diff` tidak menunjukkan perubahan di bawah `UpdateServer/docs/requirements/`. Teksnya diperiksa terhadap commit RiftScope yang lebih lama (`3005828`), dan catatan status §12-nya (2026-11-12) mendahului kode yang didokumentasikan di sini. Bila keduanya berbeda, lampiran ini mengikuti kode (OI-38).

#### A.1.2 Definisi status

| Status | Arti |
|---|---|
| Diimplementasikan | Build yang didokumentasikan melakukan apa yang diminta persyaratan. Bila dokumen persyaratan mencatat keputusan yang lebih baru (catatan §13-nya), persyaratan dibaca sebagaimana telah diubah. Perbedaan yang hanya menyangkut nama atau kode dicantumkan di Catatan dan dicatat di A.7. |
| Diimplementasikan sebagian | Sebagian persyaratan ada, atau persyaratan ada dengan perbedaan perilaku. Catatan menyebut apa yang tidak ada atau berbeda. |
| Belum diimplementasikan | Tidak ada apa pun pada build yang didokumentasikan yang memenuhi persyaratan. Butir-butir ini adalah keterbatasan yang diketahui atau pekerjaan terencana (§10). |
| Tidak berlaku | Persyaratan hanya mengikat Update Server. Matriks milik Update Server sendiri adalah US-TSD Lampiran A (repositori UpdateServer, `docs/tsd/TSD.en.md`). |

#### A.1.3 Cara bukti diverifikasi

1. Status dinilai dari kode pada commit `814d332`, bukan dari README atau dari catatan status dokumen persyaratan.
2. Setiap path yang dirujuk dalam lampiran ini telah diperiksa keberadaannya, dan setiap fungsi, kelas, atau konstanta yang disebut di samping sebuah path ditemukan melalui pencarian teks berbasis skrip di berkas tersebut.
3. Setiap pengujian di kolom Bukti verifikasi ditemukan dengan cara yang sama: baris `def` untuk pytest, judul `it("…")` untuk Vitest (96 rujukan pytest dan 9 rujukan Vitest). Pengujian pytest ditulis `api/tests/<file>::<function>`. Pengujian Vitest ditulis `web/src/<path>.test.tsx::"<test title>"`.
4. "Tidak ada pengujian otomatis" berarti tidak ditemukan pengujian yang mencakup persyaratan tersebut. Tidak ada pengujian yang dijalankan untuk lampiran ini: lampiran ini adalah pemeriksaan manual (desk check). CI menjalankan rangkaian pengujian pada setiap push ke `main` dan setiap pull request (`.github/workflows/ci.yml`, lihat §8.5).
5. Sebuah skrip mengekstrak ID dari dokumen persyaratan dan dari lampiran ini lalu membandingkannya. Hasilnya ada di A.6.

#### A.1.4 Kolom

| Kolom | Isi |
|---|---|
| ID Persyaratan | ID dari dokumen persyaratan. Invarian diberi nomor seperti di `README.md`. |
| Persyaratan | Parafrasa satu baris. (M), (S), atau (C) adalah prioritas yang diberikan dokumen persyaratan: must (wajib), should (sebaiknya), could (dapat). |
| Status | Salah satu dari empat status di A.1.2. |
| Rujukan desain | Bagian dokumen ini yang menjelaskan desainnya. §10 berarti celah tersebut termasuk Keterbatasan yang diketahui; `LIM-NN` di dalam kurung menyebut entrinya di sana. |
| Bukti implementasi | Path relatif terhadap repositori, beserta nama fungsi, kelas, atau konstanta yang menjalankan perilaku tersebut. |
| Bukti verifikasi | Pengujian yang menjalankan perilaku tersebut, atau "Tidak ada pengujian otomatis". |
| Catatan | Apa yang tidak ada atau berbeda, keputusan persyaratan §13 (D1 sampai D15) yang menjadi sandarannya, dan butir terbuka (`OI-NN`, lihat A.7). |

**Sumber:** `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§3, §7, §9 sampai §13, Lampiran A sampai E); `README.md`; `docs/licensing.md`; `.github/workflows/ci.yml`

### A.2 Invarian yang tidak dapat ditawar

`README.md` mencantumkan empat invarian yang berlaku di setiap fase build (lihat §2.3). Invarian tersebut bukan persyaratan layanan definisi, tetapi DEF-05 mensyaratkan bahwa tidak ada definisi yang dapat melemahkannya, sehingga invarian tersebut ditelusuri di sini.

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| Invarian 1 | Hanya target berizin: kepemilikan telah diverifikasi dan RoE bertanda tangan telah tersimpan sebelum tindakan apa pun dilakukan terhadap target. | Diimplementasikan | §2.3, §4.2 | `api/app/gate.py` (`evaluate_target`, `assert_actionable`); `api/app/models.py` (`Target`, constraint `ck_target_ready_verified`); `api/app/verification.py` (`check_dns_txt`, `check_well_known`) | `api/tests/test_gate.py::test_unverified_target_is_blocked`; `api/tests/test_gate.py::test_window_closed_is_blocked`; `api/tests/test_gate.py::test_preflight_blocks_unverified_target` | Gerbang juga mewajibkan proyek yang aktif dan jendela otorisasi yang terbuka. Target aplikasi seluler tidak pernah dapat ditindaklanjuti. Gerbang tidak membaca konten paket apa pun. |
| Invarian 2 | AI mengusulkan, manusia menyetujui, engine bertindak: AI tidak pernah mengirim lalu lintas ke target. | Diimplementasikan | §2.3, §4.6 | `api/app/ai/service.py` (`propose`, `approve`); `api/app/routers/ai.py` (`approve_proposal`) | `api/tests/test_ai.py::test_planner_approve_creates_awaiting_scan`; `api/tests/test_ai.py::test_developer_can_propose_but_not_approve`; `api/tests/test_ai_console.py::test_batch_proposes_for_the_most_urgent_first_and_approves_nothing` | Usulan perencana yang disetujui menjadi pemindaian berstatus `awaiting_approval`, yang kemudian memerlukan persetujuannya sendiri. Prompt dan model AI berada di luar ruang lingkup layanan definisi (persyaratan §4). |
| Invarian 3 | Non-destruktif secara bawaan: pengujian yang mengubah data dan brute force memerlukan opt-in eksplisit yang diotorisasi secara terpisah. | Diimplementasikan | §2.3, §4.3, §7.4 | `api/app/scanning/transport.py` (`ScopedHttpClient`, `SAFE_METHODS`, `NonDestructiveViolation`); `api/app/scanning/destructive.py` (`run_destructive_check`, `is_implemented`); `api/app/scanning/engines.py` (`NucleiEngine.command`); `api/app/scanning/nuclei_screen.py` (`EXCLUDED_TAGS`) | `api/tests/test_destructive.py::test_transport_blocks_state_changing_methods_by_default`; `api/tests/test_destructive.py::test_grant_requires_signed_roe`; `api/tests/test_destructive.py::test_destructive_scan_refused_without_project_grant` | Tidak ada paket yang dapat mematikan pengaman ini (DEF-05). Apa pun isi paket `nuclei-templates`, Nuclei hanya menjalankan templat HTTP, tanpa tag `intrusive`, `dos`, dan `fuzz`, tanpa DAST, dan tanpa interactsh. |
| Invarian 4 | Ruang lingkup ditegakkan di bawah AI: proxy keluar membatasi engine, yang tidak dapat menjangkau apa pun yang tidak diizinkan proxy. | Diimplementasikan | §2.3, §4.4, §7.7 | `api/app/scanning/policy.py` (`evaluate`, `EgressContext`); `api/app/scanning/egress_proxy.py` (`EgressProxy`); `api/app/scanning/transport.py` (`ScopedHttpClient`) | `api/tests/test_egress.py::test_out_of_scope_host_is_denied`; `api/tests/test_egress.py::test_metadata_ip_denied_even_when_private_allowed`; `api/tests/test_scope_hardening.py::test_proxy_forwards_the_target_port_and_refuses_the_rest` | Entri daftar probe dari sebuah paket melewati validator yang sama dengan entri operator, sehingga tetap berada dalam ruang path target (DEF-05). Panggilan agen pembaruan ke Update Server bukan lalu lintas pemindaian: panggilan itu memakai kliennya sendiri dan tidak pernah menuju target. |

**Sumber:** `README.md`; `api/app/gate.py`; `api/app/models.py` (`Target`); `api/app/verification.py`; `api/app/ai/service.py`; `api/app/routers/ai.py`; `api/app/scanning/transport.py`; `api/app/scanning/destructive.py`; `api/app/scanning/engines.py`; `api/app/scanning/nuclei_screen.py`; `api/app/scanning/policy.py`; `api/app/scanning/egress_proxy.py`; `api/app/offline/online.py` (`_client`)

### A.3 Persyaratan RiftScope

Satu tabel untuk setiap kelompok persyaratan §7. Setiap tabel mencantumkan setiap ID dalam kelompoknya, dengan urutan seperti di dokumen persyaratan.

#### A.3.1 Format definisi (DEF)

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| DEF-01 | (M) Setiap berkas definisi adalah YAML dengan satu amplop: `apiVersion`, `kind`, `metadata`, `spec`. | Diimplementasikan | §4.8, §6.3 | `api/app/offline/defs.py` (`parse_dir`, `safe_load`); `api/app/offline/package.py` (`API_VERSION`) | `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed`; `api/tests/test_definitions.py::test_definitions_ignore_fields_this_engine_does_not_know` | `apiVersion` harus `defs.riftscope/v1`, `kind` harus dikenal, dan `spec` harus berupa mapping. `metadata` tidak divalidasi. Berkas dengan lebih dari satu dokumen YAML ditolak. |
| DEF-02 | (M) Sembilan kind v1; kind baru memerlukan rilis engine, sedangkan konten baru untuk kind yang sudah dikenal tidak. | Diimplementasikan sebagian | §4.8, §6.3 | `api/app/offline/defs.py` (`KINDS`, `READ`, `Definitions.unused_kinds`) | `api/tests/test_definitions.py::test_the_import_says_what_a_package_carries_that_is_not_read`; `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed`; `api/tests/test_definitions.py::test_apk_rules_take_the_vendors_classification_under_the_operators` | Kesembilan kind dikenali. Hanya `HeaderRuleSet`, `ProbeList`, dan `ApkRuleSet` yang dibaca. Paket yang membawa `PageSignatureSet`, `CheckCatalog`, `SecretPatternSet`, `LibrarySignatureSet`, `Taxonomy`, atau `RemediationGuideSet` tetap terpasang, dan hasilnya menyebut kind tersebut sebagai tidak dibaca; kontennya tetap berada di kode. Kind yang tidak dikenal ditolak dengan `schema`. |
| DEF-03 | (M) Setiap aturan, pola, dan panduan memiliki ID stabil yang tidak pernah dipakai ulang; penghapusan meninggalkan tombstone (`deprecated`, `replaced_by` opsional); override, temuan, supresi, dan riwayat memakai ID tersebut sebagai kunci. | Diimplementasikan sebagian | §4.8, §5.1 | `api/app/offline/defs.py` (`_header_rules`, `_apk_rules`, `_probe_list`); `api/app/scanning/header_rules.py` (`load`); `api/app/scanning/wordlists.py` (`load`) | `api/tests/test_definitions.py::test_an_override_of_a_rule_the_vendor_removed_is_kept_but_not_used`; `api/tests/test_definitions.py::test_probe_lists_take_the_vendors_entries_category_by_category` | Aturan header memakai nama header sebagai kunci; `id` definisi (`hdr.<header>`) tidak dibaca. Aturan APK mempertahankan ID yang ada sekarang, entri probe memakai kategori ditambah nilai sebagai kunci, dan record CVE memakai ID CVE. `deprecated: true` dihormati untuk aturan header dan APK; `replaced_by` tidak dibaca. Pola rahasia dan panduan remediasi tidak dibaca. Temuan dan aturan supresi tidak membawa ID aturan (FND-01, FND-03). |
| DEF-04 | (M) Satu JSON Schema per kind dan `apiVersion`; RiftScope memvalidasi ulang saat pemasangan dan mengabaikan field opsional yang tidak dikenal dengan peringatan; kind atau versi mayor yang tidak dikenal membuat paket tidak kompatibel. | Diimplementasikan sebagian | §4.8, §6.3, §7.4 | `api/app/offline/defs.py` (`_header_rules`, `_probe_list`, `_apk_rules`, `DefinitionError`); `api/app/offline/packages.py` (`_validate`) | `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed`; `api/tests/test_definitions.py::test_definitions_ignore_fields_this_engine_does_not_know` | Validasi saat pemasangan berupa kode yang ditulis manual per kind, bukan JSON Schema. Field yang tidak dikenal diabaikan tanpa peringatan. Kind, `apiVersion`, atau kategori daftar probe yang tidak dikenal ditolak dengan `schema`. Validasi ketat saat build dilakukan di sisi server (US-TSD Lampiran A). |
| DEF-05 | (M) Definisi adalah data: tanpa kode, ekspresi, shell, URL yang diambil, atau path di luar paket; batas keras engine tetap berada di kode. | Diimplementasikan | §2.3, §4.8, §7.4 | `api/app/offline/defs.py` (`_probe_list`, `_header_rules`); `api/app/scanning/wordlists.py` (`clean_value`); `api/app/offline/bundle.py` (`_safe_content_path`); `api/app/scanning/transport.py` (`SAFE_METHODS`); `api/app/scanning/settings.py` (`MAX_RATE`); `api/app/scanning/killswitch.py` (`is_halted`); `api/app/scanning/engines.py` (`NucleiEngine.command`) | `api/tests/test_definitions.py::test_probe_lists_take_the_vendors_entries_category_by_category`; `api/tests/test_destructive.py::test_transport_blocks_state_changing_methods_by_default` | Nilai paket melewati validator yang sama dengan entri milik operator: path probe yang akan keluar dari ruang path target ditolak dengan `validation`. Tidak satu pun batas yang tercantum dibaca dari paket. |
| DEF-06 | (M) YAML diurai secara aman: tanpa tag khusus, ekspansi alias terbatas, ukuran dan kedalaman terbatas, hanya UTF-8. | Diimplementasikan | §4.8, §7.4 | `api/app/offline/defs.py` (`safe_load`, `MAX_YAML_BYTES`, `MAX_DEPTH`, `MAX_FILES`) | `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed` | Lebih ketat dari yang disyaratkan: anchor dan alias langsung ditolak. Batas: 2 MiB per berkas, kedalaman bersarang 40, 2.000 berkas definisi per paket, satu dokumen per berkas. |
| DEF-07 | (M) Ekspresi reguler dalam definisi berjalan di `re` Python, diperiksa terhadap catastrophic backtracking saat build, membawa jangkar literal bila memindai konten biner, dan berjalan pada input yang dibatasi. | Belum diimplementasikan | §4.8, §7.4, §10 (LIM-21) | Tidak ada: `api/app/offline/defs.py` (`READ`) tidak membaca `SecretPatternSet`, `LibrarySignatureSet`, atau `PageSignatureSet` | Tidak ada pengujian otomatis | Tidak ada kind pembawa ekspresi reguler yang dibaca, sehingga tidak ada pola vendor yang dijalankan. Pola tetap berada di kode (`api/app/secret_patterns.py`). Pemeriksaan saat build dilakukan di sisi server (US-TSD Lampiran A). |
| DEF-08 | (S) Teks yang sampai ke laporan membawa bahasa Inggris dan Bahasa Indonesia; bahasa Inggris wajib, dan terjemahan yang tidak ada kembali ke bahasa Inggris. | Belum diimplementasikan | §4.7, §4.8, §10 (LIM-39) | Tidak ada: field `i18n` diabaikan oleh `api/app/offline/defs.py` (`_header_rules`) | `api/tests/test_definitions.py::test_definitions_ignore_fields_this_engine_does_not_know` (menunjukkan bahwa `i18n` diabaikan) | Teks vendor dibaca dalam satu bahasa. Terjemahan laporan masih berasal dari kode (`api/app/reporting/i18n.py`). |
| DEF-09 | (M) Basis data CVE mempertahankan field entri yang ada sekarang, menambahkan `published`, `modified`, `references`, `purl`, `kev`, `epss`, menganggap tingkat keparahan yang tidak dikenal sebagai high, dan tetap mengimpor feed dalam format saat ini. | Diimplementasikan sebagian | §4.8, §6.3 | `api/app/scanning/cve_feed.py` (`_well_formed`, `_severity`, `_read_entries`, `active_path`); `api/app/offline/packages.py` (`CVE_FILE`, `_validate`) | `api/tests/test_cve_feed.py::test_entries_that_are_not_in_the_format_never_reach_the_matcher`; `api/tests/test_cve_feed.py::test_a_severity_nobody_stated_is_not_high`; `api/tests/test_definitions.py::test_the_later_of_a_package_and_a_v1_bundle_is_the_feed_in_use`; `api/tests/test_definitions.py::test_a_v1_bundle_still_imports` | Field yang ada sekarang dibaca dari `cve-db.jsonl` milik paket (JSON Lines biasa di dalam paket bertanda tangan, bukan zstd) dan dari JSON `nvd_cve` milik bundel v1. Field baru diterima tetapi tidak dipakai. Entri tanpa kata tingkat keparahan yang dikenal mengambil pita CVSS-nya, atau Medium bila tidak ada, bukan High (OI-39). |
| DEF-10 | (S) Paket boleh membawa fixture, yang dijalankan RiftScope terhadap engine-nya sendiri sebelum mengaktifkan paket. | Belum diimplementasikan | §4.8, §10 (LIM-37) | Tidak ada: `api/app/offline/defs.py` (`_yaml_files`) melewati berkas di bawah `tests/` | Tidak ada pengujian otomatis | Kode menyatakan bahwa fixture adalah "for a self-test this engine does not run yet". Lihat ACT-02 dan AC-08. |

#### A.3.2 Paket, versi, dan penandatanganan (PKG)

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| PKG-01 | (M) Satu paket per domain konten, masing-masing berversi dan diperbarui secara mandiri. | Diimplementasikan sebagian | §4.8, §5.1 | `api/app/offline/packages.py` (`SUPPORTED`, `standing`, `_install_one`); `api/app/models.py` (`DefinitionPackage`) | `api/tests/test_definitions.py::test_a_v2_bundle_installs_each_package_and_says_what_it_did`; `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone` | Lima paket dibaca: `cve-db`, `web-rules`, `probe-lists`, `apk-rules`, dan `nuclei-templates`, masing-masing dengan sequence dan rilis aktifnya sendiri. `remediation-kb` dan `taxonomy` ditolak dengan `unsupported`; kontennya tetap berada di kode. |
| PKG-02 | (M) Paket adalah arsip dengan manifes bertanda tangan (paket, versi, sequence, tanggal rilis dan build, skema, rentang engine, requires, entitlement, berkas, jumlah, catatan, ID kunci) yang tidak menyebut kanal. | Diimplementasikan sebagian | §6.3 | `api/app/offline/package.py` (`check_package_manifest`, `verify_package`, `PACKAGE_FORMAT`) | `api/tests/test_definitions.py::test_a_tampered_package_is_refused`; `api/tests/test_definitions.py::test_engine_versions_compare_by_number` | Yang diperiksa: `format` (`riftdef/1`), `package`, `version`, `sequence`, `released_at`, `min_engine`, `max_engine`, `schema`, `files`, `counts`, `key_id`. `entitlement` hanya diperiksa apakah berupa objek; `requires` dan `created_at` tidak dibaca. Format pada tingkat field: US-TSD §6. |
| PKG-03 | (M) Verifikasi dibangun di atas verifier bundel yang ada sekarang: tanda tangan atas manifes kanonis sebelum pembongkaran, pembacaan dibatasi oleh manifes, hanya berkas reguler yang tercantum dan dicocokkan ukuran serta hash-nya; path absolut, `..`, tautan, perangkat, dan entri yang tidak tercantum membuat paket ditolak. | Diimplementasikan | §4.8, §6.3, §7.4, §7.5 | `api/app/offline/bundle.py` (`verify`, `_BoundedReader`, `_member_name`, `_extract_listed`, `_safe_content_path`); `api/app/offline/package.py` (`_verify`) | `api/tests/test_offline.py::test_bundle_signature_is_checked_before_content_is_read`; `api/tests/test_offline.py::test_bundle_cannot_expand_beyond_what_its_manifest_declares`; `api/tests/test_offline.py::test_bundle_rejects_files_the_manifest_does_not_list`; `api/tests/test_offline.py::test_bundle_rejects_repeated_missing_and_resized_content`; `api/tests/test_definitions.py::test_a_tampered_package_is_refused` | Bundel dan paket v2 memakai ulang jalur kode v1. Setiap paket membawa tanda tangannya sendiri, yang dicoba terhadap setiap kunci vendor tepercaya. |
| PKG-04 | (M) Paket penuh selalu tersedia. (S) `cve-db` dan `nuclei-templates` juga dikirim sebagai delta, dengan fallback ke paket penuh. | Diimplementasikan sebagian | §4.8, §6.2 | `api/app/offline/updates.py` (`_download`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back` | RiftScope hanya mengunduh paket penuh (`GET /v1/packages/{name}/{sequence}`) dan tidak mendukung delta. Menjaga ketersediaan paket penuh adalah urusan sisi server (US-TSD Lampiran A). |
| PKG-05 | (M) Set definisi adalah himpunan versi paket yang aktif; ID-nya adalah hash dari daftar `package@sequence` yang diurutkan; setiap perubahan menaikkan penghitung generasi. | Diimplementasikan sebagian | §4.8, §5.1 | `api/app/offline/updates.py` (`definition_set_id`, `report`); `api/app/offline/packages.py` (`active`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back` (laporan membawa `definition_set_id`) | ID tersebut (32 digit heksadesimal pertama dari SHA-256 atas daftar itu) hanya dihitung untuk laporan status. Tidak ada penghitung generasi, dan set tersebut tidak disimpan maupun dicatat pada pemindaian (AUD-02). |
| PKG-06 | (M) Menolak paket yang `min_engine`-nya di atas versi engine, atau yang versi mayor skemanya tidak didukung, dan menyatakan bahwa pemutakhiran engine diperlukan; katalog menawarkan versi kompatibel terbaru kepada setiap engine. | Diimplementasikan | §4.8, §6.4 | `api/app/offline/packages.py` (`_install_one`); `api/app/offline/package.py` (`engine_supports`, `version_key`, `API_VERSION`); `api/app/offline/updates.py` (`check`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed`; `api/tests/test_definitions.py::test_engine_versions_compare_by_number` | Kode penolakan `engine` (juga dipakai untuk `max_engine`) dan `schema`. Pesannya berbunyi "Upgrade RiftScope to receive newer definitions", bukan "engine upgrade required". Permintaan katalog mengirim `X-RiftScope-Engine`; pemilihan versi dilakukan di sisi server. |
| PKG-07 | (S) Vendor menerbitkan definisi untuk rilis engine saat ini dan dua rilis minor sebelumnya (D14); di luar jendela itu, katalog menyatakan bahwa engine tidak lagi menerima definisi. | Belum diimplementasikan | §6.4, §10 (LIM-40) | Tidak ada | Tidak ada pengujian otomatis | Jendela penerbitan adalah kewajiban vendor (US-TSD Lampiran A). RiftScope tidak membaca sinyal di-luar-jendela dari katalog dan tidak menampilkannya. |
| PKG-08 | (M) Berkas luring menjadi `.riftbundle` v2: paket ditambah indeks bertanda tangan yang menyebut lisensi, waktu pembuatan, dan daftar pencabutan kumulatif; bundel v1 tetap dapat diimpor, dipetakan ke `cve-db`, `nuclei-templates`, dan `taxonomy`. | Diimplementasikan sebagian | §4.8, §6.3, §6.4 | `api/app/offline/package.py` (`BUNDLE_FORMAT`, `check_index`, `verify_bundle`, `bundle_format`); `api/app/routers/offline.py` (`_import_any`); `api/app/offline/service.py` (`import_bundle_file`) | `api/tests/test_definitions.py::test_a_v2_bundle_installs_each_package_and_says_what_it_did`; `api/tests/test_definitions.py::test_a_v1_bundle_still_imports`; `api/tests/test_definitions.py::test_a_bundle_may_carry_revocations_and_no_package` | v2 diimplementasikan sesuai spesifikasi. Bundel v1 tetap dapat diimpor, tetapi ke `offline_bundles`, bukan sebagai paket: yang dipakai adalah yang bertanggal lebih akhir di antara konten v1 dan paket, dan konten v1 `cwe_owasp` tidak memiliki pembaca (OI-42). |
| PKG-09 | (S) Peran kunci: kunci root luring menandatangani daftar kunci yang menyebut kunci konten, katalog, dan lisensi; RiftScope menyematkan (pin) root tersebut. | Belum diimplementasikan | §7.5, §10 (LIM-32) | `api/app/offline/trust.py` (`trusted`, `built_in`) | `api/tests/test_trust.py::test_built_in_keys_cannot_be_added_to_or_replaced`; `api/tests/test_trust.py::test_a_license_verifies_against_any_trusted_key` | Satu himpunan kunci vendor tepercaya memverifikasi lisensi, bundel, paket, dan katalog. Kunci yang tertanam di image disematkan, dan beberapa kunci dapat dipercaya berdampingan untuk rotasi, tetapi tidak ada kunci root, daftar kunci, atau pemisahan peran (D9). |

#### A.3.3 Agen pembaruan (UPD)

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| UPD-01 | (M) Mode `off`, `manual`, dan `automatic`; `RS_AIR_GAPPED=true` memaksa `off`; nilai bawaan untuk instalasi yang terhubung ditentukan oleh D2. | Diimplementasikan | §4.8 | `api/app/offline/agent.py` (`MODES`, `mode`, `forced_off`, `configure`); `api/app/models.py` (`DefinitionUpdateState`) | `api/tests/test_update_agent.py::test_a_new_install_checks_only_when_asked`; `api/tests/test_update_agent.py::test_air_gapped_or_no_server_is_off_whatever_was_chosen`; `api/tests/test_update_agent.py::test_switched_off_nothing_is_asked_of_the_vendor` | Nilai bawaannya `manual`, sesuai rekomendasi D2. `RS_UPDATE_SERVER_URL` yang tidak diatur juga memaksa `off`. `automatic` tidak dapat dipilih bila `off` dipaksakan. |
| UPD-02 | (M) Agen hanya berkomunikasi dengan URL Update Server yang dikonfigurasi, melalui HTTPS dengan TLS 1.2 atau lebih baru, serta menghormati pengaturan proxy HTTPS dan bundel CA khusus yang opsional. | Diimplementasikan | §6.2, §7.7 | `api/app/offline/online.py` (`base_url`, `problem`, `_client`); `api/app/main.py` (`create_app`); `api/app/config.py` (`Settings`) | `api/tests/test_online_activation.py::test_the_address_must_be_https_outside_development`; `api/tests/test_online_updates.py::test_no_check_when_online_is_off` | Satu alamat yang dikonfigurasi; `https://` diwajibkan di luar pengembangan dan redirect tidak diikuti (OI-49). TLS 1.2, proxy (`HTTPS_PROXY`, `ALL_PROXY`), dan bundel CA (`SSL_CERT_FILE`, `SSL_CERT_DIR`) berasal dari nilai bawaan httpx 0.28.1 dan Python (3.12 di `api/Dockerfile`, 3.13 di `deploy/Dockerfile.api`), bukan dari pengaturan RiftScope; berkas compose tidak meneruskan variabel tersebut (OI-44). |
| UPD-03 | (M) Dalam mode `automatic`, pemeriksaan setiap 6 jam secara bawaan dengan jitter acak; Check now selalu tersedia; back-off eksponensial setelah kegagalan; `Retry-After` dihormati. | Diimplementasikan | §4.8, §8.3 | `api/app/offline/agent.py` (`DEFAULT_INTERVAL_HOURS`, `INTERVAL_JITTER`, `backoff_seconds`, `claim`, `tick_in_background`); `api/app/offline/online.py` (`retry_after`); `api/app/routers/offline.py` (`check_for_updates`) | `api/tests/test_update_agent.py::test_a_new_release_installs_without_anyone_pressing_a_button`; `api/tests/test_update_agent.py::test_a_failed_check_is_remembered_and_backs_off`; `api/tests/test_update_agent.py::test_the_servers_retry_after_is_honored`; `api/tests/test_update_agent.py::test_the_wait_is_spread_and_never_short` | Interval 1 sampai 168 jam, jitter ±10 %. Back-off dimulai pada 5 menit dan berlipat dua hingga 24 jam, ±20 %. **Check for updates** berfungsi dalam mode `manual` dan `automatic`; dalam mode `off`, rute tersebut menjawab 409 secara disengaja (UPD-01). |
| UPD-04 | (M) Satu pemeriksaan: mengambil katalog bertanda tangan; memilih paket yang berhak, kompatibel, lebih baru, tidak dicabut, dan tidak di-pin; mengunduh dengan dukungan lanjutan (resumable); memverifikasi; menyiapkan (stage); memvalidasi; mengaktifkan; melaporkan. | Diimplementasikan sebagian | §4.8 | `api/app/offline/updates.py` (`check`, `read_catalog`, `_download`, `report`); `api/app/offline/packages.py` (`withdraw`, `standing`, `apply`, `_place`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back`; `api/tests/test_online_updates.py::test_a_catalog_that_is_not_the_vendors_or_not_ours_installs_nothing`; `api/tests/test_online_updates.py::test_a_download_that_is_not_the_listed_file_is_refused_on_its_own` | Setiap pemeriksaan juga meminta lisensi terlebih dahulu (LIC-07). Katalog harus lolos verifikasi, menyebut lisensi dan instalasi ini, dan belum kedaluwarsa; pencabutannya dibaca dengan kunci `package` (OI-50). Unduhan tidak dapat dilanjutkan: unduhan yang kehabisan waktu dimulai lagi pada pemeriksaan berikutnya. Tidak ada pinning. Hak penggunaan dan engine diperiksa saat pemasangan, setelah unduhan. Validasi tidak menjalankan fixture (ACT-02). |
| UPD-05 | (M) Tepat satu pembaru per penerapan, ditegakkan oleh lock basis data; worker hanya membaca penyimpanan; berkas paket berada di volume bersama `content-data`; pengaturan baru diteruskan ke berkas compose luring dan Coolify. | Diimplementasikan sebagian | §3.4, §4.8, §8.2 | `api/app/offline/agent.py` (`_exclusive`, `claim`, `_LOCK_KEY`); `api/app/offline/packages.py` (`apply`, `withdraw`); `api/app/scanning/dispatch.py` (`ExecutorLoop.tick_updates`); `compose.yaml`; `deploy/docker-compose.coolify.yml`; `deploy/docker-compose.offline.yml` | `api/tests/test_update_agent.py::test_a_due_check_is_claimed_once`; `api/tests/test_update_agent.py::test_one_check_at_a_time_across_processes` | Satu pemeriksaan pada satu waktu: klaim baris (`FOR UPDATE SKIP LOCKED`) ditambah advisory lock PostgreSQL, dan impor mengambil advisory lock kedua. Dengan `RS_SCAN_WORKER=external`, proses yang mengklaim pemeriksaan bisa berupa worker, sehingga worker dapat menulis ke penyimpanan (OI-43). `RS_UPDATE_SERVER_URL` ada di `compose.yaml` dan berkas Coolify; berkas luring mengatur `RS_AIR_GAPPED`. |
| UPD-06 | (M) Per paket: versi terpasang dan tanggal rilis, sumber, pemeriksaan terakhir, keberhasilan terakhir, galat terakhir, ketersediaan versi yang lebih baru, status pin. Status keseluruhan: Up to date, Update available, Out of date, Frozen, atau Update failed. | Diimplementasikan sebagian | §4.8, §5.1 | `api/app/models.py` (`DefinitionPackage`, `DefinitionPackageStatus`, `DefinitionUpdateState`); `api/app/routers/offline.py` (`_update_status_out`, `list_definitions`) | `api/tests/test_update_agent.py::test_a_new_release_installs_without_anyone_pressing_a_button`; `api/tests/test_update_agent.py::test_a_manual_check_leaves_its_result_for_the_page` | Yang disimpan: versi, tanggal rilis, pemeriksaan terakhir, keberhasilan terakhir, galat terakhir, dan "update available". Yang tidak disimpan: sumber (baseline, daring, atau berkas) dan pin. Tidak ada status keseluruhan yang dihitung, sehingga tidak ada status Out of date atau Frozen; halaman menampilkan hasil terakhir (`ok`, `partial`, atau `failed`). |
| UPD-07 | (M) Permintaan hanya membawa ID lisensi, ID dan token instans, versi engine, versi paket terpasang, kanal, dan kode galat; tidak pernah target, hostname, pemindaian, temuan, pengguna, atau isi berkas. | Diimplementasikan | §4.8, §6.2, §7.7 | `api/app/offline/online.py` (`register`); `api/app/offline/updates.py` (`check`, `_authorized`, `report`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back`; `api/tests/test_update_agent.py::test_a_new_release_installs_without_anyone_pressing_a_button` | Registrasi mengirim dokumen lisensi bertanda tangan, ID instalasi, dan versi engine. Setiap permintaan lain mengirim token bearer; permintaan katalog dan laporan status juga mengirim `X-RiftScope-Engine`. Laporan status mengirim `installed`, `definition_set_id`, `errors`, dan `mode`. Tidak ada kanal yang dikirim, dan `mode` tidak tercantum dalam daftar persyaratan (OI-45). |
| UPD-08 | (M) Setelah setiap percobaan, agen melaporkan statusnya (field UPD-07), sehingga vendor dapat melihat aktivasi yang gagal. | Diimplementasikan sebagian | §4.8, §6.2 | `api/app/offline/agent.py` (`check`); `api/app/offline/updates.py` (`report`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back`; `api/tests/test_online_updates.py::test_a_download_that_is_not_the_listed_file_is_refused_on_its_own` | Laporan dikirim secara upaya terbaik dan mengikuti setiap pemeriksaan yang berhasil mencapai katalog, beserta kode penolakan setiap paket. Pemeriksaan yang gagal lebih awal (tanda tangan katalog, kedaluwarsa katalog, lisensi dicabut) tidak mengirim laporan. |
| UPD-09 | (S) Mode persetujuan: paket yang diunduh menunggu admin, yang melihat ringkasan perubahan dan menyetujui atau melewati masing-masing paket. | Belum diimplementasikan | §4.8, §10 (LIM-31) | Tidak ada | Tidak ada pengujian otomatis | Setiap paket yang lolos pemeriksaan langsung terpasang. |
| UPD-10 | (S) Pin: admin menahan sebuah paket pada versinya, secara opsional hingga suatu tanggal; versi yang lebih baru tetap diunduh tetapi tidak diaktifkan. | Belum diimplementasikan | §4.8, §10 (LIM-28) | Tidak ada | Tidak ada pengujian otomatis | — |
| UPD-11 | (C) Batas bandwidth dan jendela unduhan. | Belum diimplementasikan | §4.8, §10 (LIM-41) | Tidak ada | Tidak ada pengujian otomatis | Yang ada hanya anggaran waktu per pemeriksaan: 240 detik untuk pemeriksaan manual, 30 menit untuk pemeriksaan otomatis (`api/app/offline/updates.py` `DOWNLOAD_BUDGET_SECONDS`, `api/app/offline/agent.py` `AUTOMATIC_BUDGET_SECONDS`). |

#### A.3.4 Aktivasi, rollback, dan pemindaian (ACT)

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| ACT-01 | (M) Berkas paket masuk ke direktori berversi yang baru; aktivasi adalah satu transaksi basis data yang mengganti set dan menaikkan generasi; tidak ada yang diubah di tempat; arsip dibongkar saat pemasangan. | Diimplementasikan sebagian | §4.8, §5.5 | `api/app/offline/packages.py` (`release_dir`, `_place`, `_install_one`, `_validate`) | `api/tests/test_definitions.py::test_nuclei_templates_come_from_the_package_and_an_upload_hides_them` | Setiap rilis disiapkan di samping lokasi tujuannya dan dipindahkan utuh ke `packages/<name>/<sequence>/` di bawah `RS_OFFLINE_DATA_DIR`. Flag aktif berubah di dalam transaksi impor. Tidak ada penghitung generasi. Templat Nuclei dibongkar saat pemasangan. |
| ACT-02 | (M) Sebelum mengaktifkan, muat kandidat seperti yang akan dilakukan sebuah pemindaian (mengurai setiap berkas, membangun indeks CVE, menjalankan fixture); bila gagal, buang kandidat, pertahankan set saat ini, dan tampilkan Update failed: validation. | Diimplementasikan sebagian | §4.8 | `api/app/offline/packages.py` (`_validate`); `api/app/offline/defs.py` (`parse_dir`); `api/app/scanning/cve_feed.py` (`usable_entries_file`); `api/app/scanning/nuclei.py` (`extract_archive`) | `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed` | Paket aturan diurai menjadi objek engine, `cve-db` harus memuat setidaknya satu record yang dapat dipakai, dan arsip Nuclei harus dapat dibongkar. Indeks CVE tidak dibangun dan tidak ada fixture yang dijalankan. Kegagalan ditolak dengan `validation` dan rilis yang sedang dipakai tetap berlaku; halaman menampilkan penolakan per paket, bukan "Update failed: validation". |
| ACT-03 | (M) Pemindaian atau analisis APK menetapkan seluruh set definisi saat dimulai dan mempertahankannya hingga akhir; worker eksternal mengambil set baru pada klaim berikutnya tanpa restart. | Diimplementasikan | §4.3, §4.5, §4.8 | `api/app/scanning/runner.py` (`_run_scan`); `api/app/routers/apk.py` (`_inputs`); `api/app/offline/packages.py` (`layer`, `_prune`) | Tidak ada pengujian otomatis | Pemindaian menetapkan daftar probe, aturan header, feed CVE, dan direktori templat Nuclei satu kali, sebelum ada lalu lintas. Analisis APK membaca aturan dan feed CVE-nya sebelum analisis dimulai. Setiap eksekusi membaca baris yang aktif, sehingga worker tidak perlu di-restart. Direktori rilis hanya dipangkas bila tidak aktif dan setidaknya ada empat rilis yang lebih baru di disk. |
| ACT-04 | (M) Last known good: menyimpan 3 versi sebelumnya dari setiap paket (dapat dikonfigurasi); set yang gagal dimuat di worker kembali ke set sebelumnya dan admin diberi peringatan. | Diimplementasikan sebagian | §4.8, §5.5, §8.3 | `api/app/offline/packages.py` (`KEEP_RELEASES`, `_prune`, `_withdraw`, `layer`) | `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back`; `api/tests/test_definitions.py::test_the_newest_release_left_installs_after_a_later_one_is_withdrawn` | Empat rilis per paket tetap ada di disk (rilis aktif dan tiga sebelumnya), ditetapkan di kode. Rilis yang ditarik beralih ke rilis tersimpan terbaru. Rilis yang tidak dapat dibaca saat runtime beralih ke aturan bawaan, bukan ke rilis sebelumnya, dengan satu baris log dan tanpa peringatan. |
| ACT-05 | (M) Anti-rollback: menolak `sequence` yang lebih rendah dari yang tertinggi terpasang (`downgrade`), kecuali rollback admin yang diaudit atau pencabutan oleh vendor; mengimpor ulang versi yang terpasang tidak melakukan apa-apa. | Diimplementasikan | §4.8, §7.5 | `api/app/offline/packages.py` (`_standing`, `standing`) | `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back`; `api/tests/test_definitions.py::test_the_newest_release_left_installs_after_a_later_one_is_withdrawn`; `api/tests/test_definitions.py::test_a_v2_bundle_installs_each_package_and_says_what_it_did` | Sequence tertinggi hanya menghitung rilis yang belum ditarik vendor; begitulah pengecualian pencabutan bekerja. Impor ulang menjawab `unchanged`. Pengecualian rollback admin tidak ada (ACT-06). |
| ACT-06 | (M) Admin dapat melakukan rollback paket ke versi tersimpan mana pun dan harus memberikan alasan. | Belum diimplementasikan | §4.8, §10 (LIM-28) | Tidak ada: tidak ada rute rollback di `api/app/routers/offline.py` | Tidak ada pengujian otomatis | Rilis tersimpan hanya dipakai sebagai fallback setelah pencabutan. |
| ACT-07 | (M) Setiap image menyertakan set baseline; instans yang belum mengunduh apa pun berjalan dengannya; paket terpasang yang lebih baru menggantikannya. | Diimplementasikan sebagian | §4.8 | `api/app/scanning/header_rules.py` (`BUILT_IN`, `DEFAULT_HEADER_RULES`); `api/app/scanning/wordlists.py` (`BUILT_IN`, `DEFAULTS`); `api/app/apk/rules.py` (`base_rules`); `api/app/scanning/checks.py` (`_BUILTIN_FEED`) | `api/tests/test_header_rules.py::test_load_defaults_when_no_rows`; `api/tests/test_wordlists.py::test_load_defaults_when_no_rows`; `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back` | Instalasi baru, tanpa lisensi, dan air-gapped berperilaku seperti sebelumnya. Baseline-nya berupa konstanta di kode, bukan set YAML berversi (persyaratan MIG-01), sehingga tidak memiliki versi dan tidak menjadi bagian dari ID set. Rilis terpasang mana pun menggantikannya. Tidak ada templat Nuclei baseline dan tidak ada basis data CVE baseline selain beberapa entri bawaan. |
| ACT-08 | (S) Saat `cve-db` berubah, mencocokkan ulang bukti perangkat lunak yang tersimpan tanpa pemindaian ulang dan mencantumkan kecocokan baru sebagai saran. | Belum diimplementasikan | §4.8, §10 (LIM-34) | Tidak ada | Tidak ada pengujian otomatis | Fase 4 dalam persyaratan. Kecocokan baru hanya muncul bila pemindaian atau analisis APK dijalankan lagi. |

#### A.3.5 Lisensi dan hak penggunaan (LIC)

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| LIC-01 | (M) Lisensi v2 menambahkan blok `updates` bertanda tangan (`until`, `packages` atau `tier`, `channels`, `max_instances`); setiap field v1 dan pembungkusnya tetap bermakna sama. | Diimplementasikan sebagian | §4.9, §6.3 | `api/app/offline/license.py` (`License`, `_updates_until`, `_parse_payload`, `FORMAT_V2`) | `api/tests/test_offline.py::test_license_v2_fields_round_trip_and_unknown_values_are_kept` | RiftScope hanya membaca `updates.until`; `packages`, `tier`, `channels`, dan `max_instances` diabaikan dan diserahkan kepada Update Server. Pembungkus dan field v1 tidak berubah. Format pada tingkat field: US-TSD §6. |
| LIC-02 | (M) Penggunaan produk dan pembaruan terpisah: penggunaan produk mempertahankan kedaluwarsa, masa tenggang 14 hari, dan kode penolakannya; `updates` hanya menentukan definisi mana yang terpasang. | Diimplementasikan | §4.9 | `api/app/offline/license.py` (`verify`, `GRACE_DAYS`); `api/app/entitlements.py` (`current`, `from_license`); `api/app/offline/packages.py` (`_install_one`) | `api/tests/test_offline.py::test_grace_period_still_allows`; `api/tests/test_offline.py::test_expired_license_falls_back_to_community`; `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end` | Dibaca sebagaimana diubah oleh model edisi (catatan persyaratan §13, `docs/licensing.md` §5): setelah masa tenggang, instalasi berjalan sebagai Community alih-alih memblokir perubahan data, dan kode penolakannya adalah `feature`, `limit`, dan `entitlement`, bukan `expired`, `cap`, dan `module` (OI-41). |
| LIC-03 | (M) Hak penggunaan ditegakkan dua kali: Update Server hanya menyajikan paket yang berhak, dan RiftScope menolak paket yang tidak berhak, baik daring maupun dari berkas (`entitlement`). | Diimplementasikan sebagian | §4.8, §4.9 | `api/app/offline/packages.py` (`import_file`, `_install_one`); `api/app/offline/updates.py` (`_entitled`); `api/app/offline/service.py` (`assert_content_entitled`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_online_updates.py::test_a_release_from_after_the_update_subscription_is_refused`; `api/tests/test_definitions.py::test_only_an_admin_with_a_license_for_updates_imports` | RiftScope memeriksa fitur `content.updates` dan aturan tanggal rilis (LIC-04). RiftScope tidak memeriksa paket terhadap daftar `updates.packages` milik lisensi atau modulnya (LIC-12). Sisi server dijelaskan di US-TSD Lampiran A. |
| LIC-04 | (M) Paket hanya terpasang bila `released_at` bertanda tangannya jatuh pada atau sebelum `updates.until` bertanda tangan milik lisensi; tidak diperlukan jam tepercaya; paket yang lebih awal tetap dapat dipakai. | Diimplementasikan | §4.8, §4.9, §7.5 | `api/app/offline/packages.py` (`_install_one`); `api/app/offline/service.py` (`assert_content_entitled`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_online_updates.py::test_a_release_from_after_the_update_subscription_is_refused`; `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end` | Ditolak dengan `entitlement`; pesannya menyebut kedua tanggal. Paket yang dirilis pada hari terakhir tetap terpasang. Bundel v1 dicocokkan dengan `created_at` bertanda tangannya. Tidak ada yang terpasang yang dihapus saat langganan berakhir. |
| LIC-05 | (M) Lisensi v1 (D4): diperlakukan sebagai `updates.until = expires_at`, dengan semua paket dari modul berlisensi pada kanal `stable`. | Diimplementasikan | §4.9 | `api/app/entitlements.py` (`from_license`, `_LEGACY_MODULES`) | Tidak ada pengujian otomatis untuk fallback `expires_at` | Lisensi tanpa `updates` mendapat `expires_at` sebagai akhir pembaruannya, kecuali lisensi perpetual, yang tidak mendapatkannya (OI-47). `content.updates` diberikan bersama modul `scanning` atau daftar modul yang kosong. Pemilihan kanal dilakukan di sisi server. |
| LIC-06 | (M) Instans tanpa lisensi (D3): hanya baseline, tanpa pembaruan daring, impor berkas ditolak dengan `entitlement`. | Diimplementasikan | §4.8, §4.9 | `api/app/entitlements.py` (`EDITION_FEATURES`, `require_feature`); `api/app/routers/offline.py` (`import_bundle`, `check_for_updates`); `api/app/offline/agent.py` (`configure`) | `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end`; `api/tests/test_online_updates.py::test_only_an_admin_with_a_license_for_updates_checks`; `api/tests/test_update_agent.py::test_automatic_needs_a_license_that_includes_updates` | Community tidak memiliki `content.updates`, sehingga impor, pemeriksaan, dan mode `automatic` ditolak. Penolakannya berupa HTTP 403 dengan kode `feature` (`content.updates`), bukan `entitlement` (OI-41). Lisensi trial diterbitkan di sisi server. |
| LIC-07 | (S) Dalam mode `manual` dan `automatic`, agen mengambil lisensi terbaru yang diterbitkan untuk registrasinya. | Diimplementasikan | §4.9 | `api/app/offline/updates.py` (`check`, `_refresh_license`); `api/app/offline/service.py` (`install_license`) | `api/tests/test_online_updates.py::test_a_renewed_license_arrives_with_the_check`; `api/tests/test_update_agent.py::test_a_renewed_license_arrives_with_an_automatic_check` | Setiap pemeriksaan terlebih dahulu memanggil `GET /v1/license` dan memasang dokumen yang lebih baru setelah verifikasi lokal penuh. Dokumen yang tidak lolos verifikasi tidak mengubah apa pun dan pemeriksaan tetap berlanjut. |
| LIC-08 | (S) Notifikasi 30, 14, 7, dan 1 hari sebelum `updates.until` dan sebelum `expires_at`. | Belum diimplementasikan | §4.10, §10 (LIM-38) | Tidak ada: `api/app/notify.py` (`EVENTS`) tidak memiliki peristiwa lisensi | Tidak ada pengujian otomatis | Aplikasi web menampilkan banner lisensi (masa tenggang, kedaluwarsa, tidak valid, aktivasi jatuh tempo, batas hampir tercapai), tetapi tidak ada notifikasi yang dikirim (`web/src/features/licensing/notice.ts`, `licenseNotice`). |
| LIC-09 | (S) Update Server menegakkan `max_instances` melalui registrasi; admin dapat melepaskan registrasi saat memindahkan instalasi. | Diimplementasikan sebagian | §4.9, §6.2 | `api/app/offline/online.py` (`register`, `_refusal`) | `api/tests/test_online_activation.py::test_refusals_are_said_plainly` | Penegakan dilakukan di sisi server (US-TSD Lampiran A). RiftScope mendaftar dan menjelaskan `registration_limit` dengan bahasa yang mudah dipahami, tetapi tidak memiliki tindakan untuk melepaskan registrasinya sendiri. |
| LIC-10 | (M) Mencabut lisensi di Update Server hanya menghentikan pembaruan; tindakan itu tidak pernah mengunci produk dari jarak jauh. | Diimplementasikan | §4.9 | `api/app/offline/updates.py` (`check`) | `api/tests/test_online_updates.py::test_a_catalog_that_is_not_the_vendors_or_not_ours_installs_nothing` | Lisensi yang dicabut (`license_status` katalog, atau kode `revoked` dari `/v1/license`) mengakhiri pemeriksaan dengan "What is installed stays in use". Lisensi terpasang tetap berlaku; hanya dokumen lisensi bertanda tangan vendor yang lebih baru yang dapat menggantikannya (D5). |
| LIC-11 | (S) `released_at` terbaru dari paket terpasang dan waktu katalog bertanda tangan menjadi masukan bagi penanda tanggal tertinggi (clock high-water mark); admin mendapat fungsi reset yang diaudit. | Belum diimplementasikan | §4.9, §7.5, §10 (LIM-11) | Tidak ada: `api/app/offline/service.py` (`observe_date`) hanya memasukkan tanggal sistem | Tidak ada pengujian otomatis | Penanda yang terdorong maju masih memerlukan akses basis data untuk diatur ulang. |
| LIC-12 | (M) Paket dipetakan ke modul (D1, D6); paket yang memerlukan modul yang tidak dimiliki lisensi tidak ditawarkan dan tidak dapat dipasang. | Diimplementasikan sebagian | §4.8, §4.9 | `api/app/entitlements.py` (`Feature`, `_LEGACY_MODULES`); `api/app/offline/package.py` (`check_package_manifest`) | Tidak ada pengujian otomatis | Tidak ada pemeriksaan modul per paket: `entitlement` dalam manifes hanya diperiksa apakah berupa objek. Kelima paket yang dibaca semuanya merupakan konten `scanning` (D6 mempertahankan `apk-rules` di bawah `scanning`), dan `content.updates` membatasi semuanya sekaligus. Tidak menawarkannya adalah urusan sisi server. |

#### A.3.6 Konfigurasi dan override operator (OVR)

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| OVR-01 | (M) Lapisan yang dicocokkan berdasarkan ID stabil, masing-masing di atas lapisan sebelumnya: definisi vendor, override operator, pengaturan per target, opsi per pemindaian. | Diimplementasikan | §4.3, §4.8 | `api/app/scanning/header_rules.py` (`base`, `load`, `merged`); `api/app/scanning/wordlists.py` (`base`, `load`); `api/app/apk/rules.py` (`base_rules`, `effective`); `api/app/scanning/target_settings.py` (`TargetScanSettings`) | `api/tests/test_definitions.py::test_an_override_keeps_its_fields_and_follows_the_vendor_on_the_rest`; `api/tests/test_definitions.py::test_probe_lists_take_the_vendors_entries_category_by_category`; `api/tests/test_definitions.py::test_apk_rules_take_the_vendors_classification_under_the_operators` | Rilis yang aktif, atau aturan bawaan, menjadi dasarnya; baris operator hanya menyimpan perbedaannya. Pengaturan per target dan opsi per pemindaian mempersempit lalu lintas dan memilih pemeriksaan; keduanya tidak mengedit field definisi. Aturan header memakai nama header sebagai kunci. |
| OVR-02 | (M) Pembaruan tidak pernah mengubah override operator atau konten buatan operator. (S) Templat Nuclei operator berjalan berdampingan dengan milik vendor; sampai fitur itu ada, UI memberi tahu bila unggahan atau mount menyembunyikan pembaruan vendor. | Diimplementasikan sebagian | §4.8 | `api/app/offline/packages.py` (`_install_one`); `api/app/scanning/nuclei.py` (`resolve_templates_dir`, `availability`); `web/src/features/system/ScanConfigurationPage.tsx` | `api/tests/test_definitions.py::test_an_override_keeps_its_fields_and_follows_the_vendor_on_the_rest`; `api/tests/test_definitions.py::test_nuclei_templates_come_from_the_package_and_an_upload_hides_them`; `web/src/features/system/ScanConfigurationPage.test.tsx::"says when an upload hides the vendor's Nuclei templates"` | Bagian (M) terpenuhi: pemasangan hanya menulis baris `definition_packages` dan berkas paket. Bagian (S) belum: set templat yang di-mount atau diunggah menggantikan milik vendor. Pemberitahuan sementara ditampilkan (`vendor_hidden`). |
| OVR-03 | (M) Bila vendor mengubah field yang di-override operator, override tetap berlaku dan butir tersebut ditandai **Vendor changed since your override** dengan dasar lama, dasar baru, override, opsi pertahankan milik saya, dan ambil milik vendor; setiap override mencatat `based_on`. | Diimplementasikan sebagian | §4.8, §5.1 | `api/app/scanning/header_rules.py` (`made_against`, `merged`, `drift`, `is_override`); `api/app/routers/system.py` (`put_header_rule`, `_header_rules_payload`); `web/src/features/system/ScanConfigurationPage.tsx` | `api/tests/test_definitions.py::test_an_override_keeps_its_fields_and_follows_the_vendor_on_the_rest`; `api/tests/test_definitions.py::test_an_override_from_before_packages_is_read_against_the_built_in_rule`; `web/src/features/system/ScanConfigurationPage.test.tsx::"flags a field the vendor changed under an override, and settles it either way"` | Sudah diterapkan untuk aturan header, dengan **Keep mine** dan **Take vendor's**; baris yang disimpan sebelum kolom ini ada dibaca terhadap aturan bawaan (persyaratan MIG-03). Override aturan APK mempertahankan nilai CWE dan OWASP-nya tetapi tidak mencatat dasar dan tidak menampilkan drift. |
| OVR-04 | (M) Override yang ID-nya telah dinyatakan usang (deprecated) oleh vendor tetap disimpan tetapi tidak aktif, ditandai, dan menunjuk ke `replaced_by`. | Diimplementasikan sebagian | §4.8 | `api/app/scanning/header_rules.py` (`is_retired`, `load`); `api/app/routers/system.py` (`_header_rules_payload`) | `api/tests/test_definitions.py::test_an_override_of_a_rule_the_vendor_removed_is_kept_but_not_used`; `web/src/features/system/ScanConfigurationPage.test.tsx::"keeps an override of a rule the vendor removed, out of use, with only a way to delete it"` | Aturan header: asal `retired`, badge **removed by vendor**, disimpan tetapi tidak dipakai. `replaced_by` tidak dibaca. Paket tidak dapat menghapus aturan APK. |
| OVR-05 | (M) Pemeriksaan atau aturan yang dinonaktifkan operator tetap nonaktif setelah pembaruan; aturan vendor baru datang dalam keadaan aktif kecuali paketnya menyatakan `default_enabled: false`. | Diimplementasikan sebagian | §4.8 | `api/app/offline/defs.py` (`VendorHeaderRule`, `_probe_list`); `api/app/scanning/header_rules.py` (`Base`, `load`); `api/app/apk/rules.py` (`base_rules`) | `api/tests/test_definitions.py::test_a_rule_the_vendor_ships_switched_off_stays_off_until_turned_on`; `api/tests/test_definitions.py::test_probe_lists_take_the_vendors_entries_category_by_category` | Penonaktifan oleh operator bertahan untuk aturan header, entri probe, dan aturan APK. `default_enabled: false` berfungsi untuk aturan header, dan `enabled: false` membuang entri probe. Untuk aturan APK, nilai itu diurai tetapi diabaikan. Mode persetujuan (UPD-09) tidak ada. |
| OVR-06 | (S) Ekspor dan impor konfigurasi pemindaian mendapat format YAML dan tetap mendukung JSON; dokumennya hanya memuat lapisan operator ditambah `based_on`; mengimpornya ke set lain melaporkan drift. | Diimplementasikan sebagian | §4.8, §6.1 | `api/app/routers/system.py` (`export_scan_config`, `import_scan_config`, `_based_on`, `_rule_base`); `web/src/features/system/ScanConfigurationPage.tsx` | `api/tests/test_definitions.py::test_export_and_import_carry_what_the_edits_were_made_over`; `web/src/features/system/ScanConfigurationPage.test.tsx::"warns before importing a configuration made over other vendor rules"` | Hanya JSON (`version: 1`). `based_on` dan `base` setiap aturan header ikut dibawa. Aplikasi web memberi peringatan sebelum impor yang dibuat di atas paket lain, dan entri audit `scan_config.import` mencatat kedua set; respons API tidak melaporkan drift. |
| OVR-07 | (M) Riwayat konfigurasi mencatat pembaruan definisi sebagai entri tersendiri; mengembalikan konfigurasi tidak pernah mengembalikan definisi, dan rollback definisi tidak pernah menyentuh konfigurasi. | Diimplementasikan | §4.8, §7.6 | `api/app/scan_config_history.py` (`ACTION_PREFIXES`, `ACTION_LABELS`, `note_audit`); `api/app/routers/system.py` (`export_scan_config`) | `api/tests/test_definitions.py::test_export_and_import_carry_what_the_edits_were_made_over`; `api/tests/test_scan_config_history.py::test_revert_goes_through_import_validation` | Memasang atau menarik paket aturan membuat versi berlabel "Definitions updated" atau "Definitions withdrawn by the vendor". Pengembalian (revert) melewati jalur impor, yang tidak pernah menyentuh paket. Tidak ada rollback oleh admin (ACT-06); fallback akibat pencabutan tidak menyentuh baris operator. |

#### A.3.7 Luring dan terisolasi penuh (OFF)

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| OFF-01 | (M) Impor berkas melewati pemeriksaan yang sama dengan unduhan: tanda tangan, hash, skema, kompatibilitas, anti-rollback, hak penggunaan, dan validasi. | Diimplementasikan | §4.8 | `api/app/offline/packages.py` (`import_file`, `apply`, `_install_one`); `api/app/offline/updates.py` (`check`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_definitions.py::test_a_tampered_package_is_refused`; `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back` | Impor bundel dan pemeriksaan daring sama-sama berakhir di `packages.apply`, dengan kode penolakan yang sama; unduhan yang gagal menambahkan `download`. Bundel v1 memiliki pemeriksaannya sendiri yang lebih kasar (`api/app/offline/service.py` `import_bundle_file`). |
| OFF-02 | (M) Impor melewati unggahan bertahap (chunked) yang sudah ada dan API; setiap paket dalam bundel terpasang atau ditolak secara mandiri, dan hasilnya dilaporkan per paket. | Diimplementasikan | §4.8, §6.1 | `api/app/routers/offline.py` (`import_bundle`, `_definitions_out`); `api/app/uploads.py` | `api/tests/test_offline.py::test_a_bundle_sent_in_pieces_is_imported_like_one_sent_whole`; `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `web/src/features/system/OfflinePage.test.tsx::"lists what each package of a v2 bundle did, and the releases in use"` | `POST /api/system/bundles` menerima berkas atau ID unggahan yang sudah selesai. Satu entri audit ditulis per paket. |
| OFF-03 | (S) Bundel v2 dibangun untuk satu lisensi dan indeksnya menyebut `license_id`; RiftScope hanya mengimpor bundel yang dibangun untuk lisensi yang terpasang. | Diimplementasikan | §4.8, §6.3 | `api/app/offline/packages.py` (`import_file`) | `api/tests/test_definitions.py::test_a_bundle_built_for_another_license_is_refused_whole`; `api/tests/test_definitions.py::test_a_package_bundle_needs_the_license_it_was_built_for` | Seluruh bundel ditolak sebelum paket apa pun dibaca. |
| OFF-04 | (S) RiftScope mengekspor berkas status kecil (ID lisensi, versi terpasang, versi engine) agar portal dapat membangun bundel delta. | Belum diimplementasikan | §4.8, §10 (LIM-42) | Tidak ada | Tidak ada pengujian otomatis | — |
| OFF-05 | (C) Mirror on-premises menyinkronkan dari Update Server, tidak memegang kunci penandatanganan, dan melayani instans internal, yang memverifikasi tanda tangan vendor secara end-to-end. | Belum diimplementasikan | §4.8, §6.2, §10 (LIM-34) | Tidak ada | Tidak ada pengujian otomatis | Belum ada mirror. RiftScope sudah memverifikasi katalog dan setiap paket terhadap kunci vendor (`api/app/offline/updates.py` `read_catalog`), sehingga server yang diajaknya berkomunikasi tidak dipercaya untuk urusan konten. |

#### A.3.8 Antarmuka pengguna (UI)

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| UI-01 | (M) **Licensing & Offline** menjadi "Licensing & Updates", dengan status definisi, tabel paket (versi, tanggal rilis, usia, sumber, status, pin; rollback dan pin), pengaturan pembaruan (mode, jadwal, URL server, proxy, persetujuan), riwayat pembaruan, langganan pada kartu lisensi, serta impor v1 dan v2. | Diimplementasikan sebagian | §3.3, §4.8 | `web/src/features/system/OfflinePage.tsx` (`OfflinePage`, `DefinitionPackages`, `UpdateSettings`, `LastCheck`, `LicenseDetails`); `web/src/lib/nav.ts` | `web/src/features/system/OfflinePage.test.tsx::"lists what each package of a v2 bundle did, and the releases in use"`; `web/src/features/system/OfflinePage.test.tsx::"says what the last check did, and switches automatic on only after saying what it sends"`; `web/src/features/system/OfflinePage.test.tsx::"calls out a perpetual license: it never expires, updates run to a date, and its add-ons"` | Halaman dan entri navigasinya masih berjudul **Licensing & Offline**. Yang ada: status pemeriksaan terakhir, tabel **Definition packages** (**Package**, **Release** beserta tanggalnya, **Signing key**, **Imported**, **State**), mode (**Off**, **Manual**, **Automatic**) dan intervalnya, **Updates until** pada kartu lisensi, serta **Import bundle** untuk v1 dan v2. Yang tidak ada: usia, sumber, pin, dan rollback; pengaturan URL server, proxy, dan persetujuan; riwayat pembaruan; paket dan kanal pada kartu lisensi. |
| UI-02 | (M) Badge status yang terlihat oleh setiap pengguna yang sudah masuk, dan banner bila definisi berstatus Out of date, Frozen, atau Update failed. | Belum diimplementasikan | §3.3, §4.8, §10 (LIM-38) | Tidak ada: `web/src/features/licensing/LicenseBanner.tsx` (`LicenseBanner`) hanya mencakup status lisensi | Tidak ada pengujian otomatis | Status definisi hanya ditampilkan di halaman yang khusus Admin. |
| UI-03 | (M) Konfigurasi pemindaian menunjukkan asal setiap butir (`vendor · <package> <version>`, di-override, kustom) beserta penanda drift; sumber Nuclei menunjukkan versi paket dan apakah unggahan atau mount menyembunyikannya. | Diimplementasikan | §3.3, §4.8 | `web/src/features/system/SourceBadge.tsx` (`SourceBadge`); `web/src/features/system/ScanConfigurationPage.tsx`; `api/app/routers/system.py` (`_source_out`); `api/app/scanning/nuclei.py` (`availability`) | `api/tests/test_definitions.py::test_the_page_says_where_the_rules_come_from`; `web/src/features/system/ScanConfigurationPage.test.tsx::"names the vendor's package, or says the rules are built in"`; `web/src/features/system/ScanConfigurationPage.test.tsx::"says when an upload hides the vendor's Nuclei templates"` | Sumber ditampilkan per bagian (aturan header, daftar probe, aturan APK) sebagai `vendor · <package> <version>` atau `built-in`, dengan badge asal per aturan header (**edited**, **disabled**, **custom**, **removed by vendor**). |
| UI-04 | (M) Detail pemindaian, analisis APK, dan setiap laporan menampilkan set definisi; temuan menampilkan ID aturan yang memunculkannya dan versi paketnya. | Belum diimplementasikan | §4.5, §4.7, §10 (LIM-29) | Tidak ada | Tidak ada pengujian otomatis | Bergantung pada AUD-02. |
| UI-05 | (M) Mengganti "RiftScope never phones home" dengan pernyataan yang benar untuk mode yang dikonfigurasi dan menyebut apa yang dikirim. | Diimplementasikan | §3.3, §4.8 | `web/src/features/system/OfflinePage.tsx` (`vendorContact`, `SENT`) | `web/src/features/system/OfflinePage.test.tsx::"says what the last check did, and switches automatic on only after saying what it sends"`; `web/src/features/system/OfflinePage.test.tsx::"does not offer a check on an air-gapped install"` | Bila tidak ada Update Server yang dapat dijangkau (air-gapped, atau tanpa URL), halaman masih menyatakan "RiftScope never phones home", yang memang benar dalam kondisi itu. Dalam mode `off`, `manual`, dan `automatic`, halaman menyatakan kapan vendor dihubungi dan apa yang dikirim. |
| UI-06 | (M) Mengubah pengaturan pembaruan, mengimpor, menyetujui, melakukan pin, dan melakukan rollback memerlukan `system:manage`. | Diimplementasikan | §7.3 | `api/app/routers/offline.py` (`Admin`, `set_update_settings`, `import_bundle`, `check_for_updates`); `api/app/rbac.py` (`Permission`) | `api/tests/test_update_agent.py::test_an_administrator_switches_automatic_on_and_it_is_audited`; `api/tests/test_definitions.py::test_only_an_admin_with_a_license_for_updates_imports`; `api/tests/test_online_updates.py::test_only_an_admin_with_a_license_for_updates_checks` | Setiap tindakan yang ada memerlukan `system:manage`, yang hanya dipegang Admin. Persetujuan, pin, dan rollback tidak ada (UPD-09, UPD-10, ACT-06). |

#### A.3.9 Asal-usul, audit, dan notifikasi (AUD)

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| AUD-01 | (M) Log audit berantai hash mencatat `definitions.install`, `.activate`, `.rollback`, `.revoked`, `.pin`, `.approve`, `definitions.reject` beserta alasannya, `updates.settings`, `license.refresh`, dan `license.clock_reset`. | Diimplementasikan sebagian | §7.6 | `api/app/audit.py` (`record`, `verify_chain`); `api/app/offline/agent.py` (`audit_results`, `_audit_check`, `configure`) | `api/tests/test_definitions.py::test_a_v2_bundle_installs_each_package_and_says_what_it_did`; `api/tests/test_update_agent.py::test_an_administrator_switches_automatic_on_and_it_is_audited`; `api/tests/test_online_updates.py::test_a_renewed_license_arrives_with_the_check`; `api/tests/test_audit.py::test_tampering_breaks_the_chain` | Yang dicatat: `definitions.install` (pemasangan dan aktivasi adalah satu langkah), `definitions.reject` (alasan `signature`, `hash`, `revoked`, `engine`, `schema`, `entitlement`, `downgrade`, `validation`, `unsupported`, `download`), `definitions.revoked`, `definitions.check`, `updates.settings`, dan `license.install` dengan `via: update_check` sebagai pengganti `license.refresh`. Yang tidak dicatat: activate, rollback, pin, approve, dan `license.clock_reset` (OI-46). |
| AUD-02 | (M) Setiap pemindaian dan analisis APK menyimpan ID set definisinya; setiap temuan menyimpan ID stabil aturan yang memunculkannya (`rule_ref`). | Belum diimplementasikan | §4.3, §4.5, §5.1, §10 (LIM-29) | Tidak ada: `api/app/models.py` (`Scan`, `ApkAnalysis`, `Finding`) tidak memiliki kolom semacam itu | Tidak ada pengujian otomatis | Rilis asal suatu hasil tidak dapat diketahui setelah kejadian. |
| AUD-03 | (M) Uji ulang memakai set definisi saat ini. | Diimplementasikan | §4.3 | `api/app/scanning/retest.py` (`retest_finding`) | `api/tests/test_scan_engine.py::test_retest_uses_the_operator_probe_lists`; `api/tests/test_triage.py::test_a_retest_does_not_close_a_header_finding_because_its_rule_was_edited` | Uji ulang memuat daftar probe, aturan header, dan feed CVE yang berlaku saat uji ulang dimulai. FND-04 mencakup temuan yang tidak lagi dilaporkannya. |
| AUD-04 | (M) Notifikasi untuk pembaruan terpasang (ringkasan harian), pembaruan gagal, rollback atau pencabutan diterapkan, definisi usang, langganan akan berakhir atau telah berakhir, dan pemutakhiran engine diperlukan. | Belum diimplementasikan | §4.10, §10 (LIM-38) | Tidak ada: `api/app/notify.py` (`EVENTS`) | Tidak ada pengujian otomatis | Yang ada hanya lima peristiwa pemindaian, temuan, dan penerimaan risiko, ditambah peristiwa uji. |

#### A.3.10 Kesinambungan temuan (FND)

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| FND-01 | (M) Pembaruan definisi tidak pernah memecah temuan: setiap temuan membawa `rule_ref` dan dicocokkan berdasarkan target, kelas pengujian, `rule_ref`, endpoint, dan param. | Diimplementasikan sebagian | §4.3, §5.1 | `api/app/scanning/runner.py` (`_find_existing`, `_rule_keyed`, `_RULE_KEYED_ENGINES`); `api/app/scanning/checks.py` (`check_banner_disclosure`: temuan CVE dicatat dengan `CWE-1395`) | `api/tests/test_review_store.py::test_a_cwe_added_by_an_update_keeps_the_finding_and_its_triage`; `api/tests/test_scan_engine.py::test_changing_a_rule_cwe_keeps_the_same_finding`; `api/tests/test_apk_api.py::test_changing_a_rules_cwe_keeps_the_finding_and_its_history` | Tidak ada `rule_ref`. Bila sidik (fingerprint) temuan (target, endpoint, param, dan CWE) tidak tercatat, runner mengambil satu-satunya temuan dengan pemeriksaan, engine, param, dan lokasi yang sama, untuk setiap pemeriksaan; di luar header keamanan dan engine Nuclei, ZAP, serta APK, judulnya juga harus cocok. Temuan CVE banner memakai param `banner:<product>` dan CWE yang tetap, sehingga CWE yang ditetapkan ulang oleh NVD tidak memengaruhinya. Perubahan judul dan CWE sekaligus pada pemeriksaan yang judulnya harus cocok masih akan memecah temuan. |
| FND-02 | (M) Saat terdeteksi ulang, tingkat keparahan (kecuali telah dikonfirmasi manusia), CVSS, ID CVE, bukti, remediasi, dan referensi mengikuti definisi; judul dan deskripsi tetap seperti saat pertama kali dilaporkan. | Diimplementasikan sebagian | §4.3 | `api/app/scanning/runner.py` (`upsert_findings`, `_refresh`) | `api/tests/test_review_store.py::test_a_priority_a_person_chose_and_a_confirmed_severity_stand`; `api/tests/test_apk_api.py::test_a_human_confirmed_severity_survives_the_next_build`; `api/tests/test_review_store.py::test_a_description_that_names_what_was_seen_follows_the_evidence` | Setiap field yang tercantum mengikuti definisi dan judul tetap. Deskripsi diganti saat terdeteksi ulang (OI-40). |
| FND-03 | (M) Aturan supresi menyimpan `rule_ref` dan mencocokkannya bersama kelas pengujian dan param, alih-alih judul dan CWE yang persis sama. | Belum diimplementasikan | §4.3, §5.1, §10 (LIM-30) | Tidak ada: `api/app/suppressions.py` (`_matching`, `_describes`, `create_rule`) masih mencocokkan kelas pengujian, CWE, param, dan judul yang persis sama | Tidak ada pengujian otomatis | Vendor yang mengubah redaksi judul sebuah aturan membuat temuan baru lolos dari aturan positif palsu (AC-16). |
| FND-04 | (M) Temuan yang tidak dilaporkan lagi karena pembaruan menghapus, menonaktifkan, atau mengubah aturannya tidak ditandai telah diperbaiki, dan uji ulang menyatakan alasannya. | Diimplementasikan sebagian | §4.3 | `api/app/findings_scope.py` (`could_reobserve`, `_asked_about`, `latest_run`); `api/app/scanning/runner.py` (`_absent_templates`); `api/app/scanning/retest.py` (`_narrowed`, `_is_the_finding`) | `api/tests/test_review_store.py::test_a_rule_or_probe_switched_off_does_not_make_its_findings_gone`; `api/tests/test_review_wiring.py::test_a_nuclei_run_records_the_templates_of_earlier_findings_it_did_not_have`; `api/tests/test_review_flow.py::test_a_retest_of_a_path_no_longer_in_the_lists_is_no_verdict`; `api/tests/test_triage.py::test_a_retest_does_not_close_a_header_finding_because_its_rule_was_edited` | Pemindaian: temuan semacam itu berbunyi "not checked", tidak pernah "no longer observed" (aturan header dinonaktifkan atau dihapus, path probe dihapus, templat Nuclei hilang dari pustaka). Uji ulang: path probe yang dihapus tidak menghasilkan putusan, beserta alasannya; aturan header yang CWE-nya berubah tetap dapat direproduksi. Berdasarkan pembacaan kode, uji ulang atas temuan header yang aturannya dinonaktifkan atau dihapus menutupnya sebagai telah diperbaiki (OI-48). |

**Sumber:** `api/app/offline/agent.py`, `api/app/offline/updates.py`, `api/app/offline/online.py`, `api/app/offline/packages.py`, `api/app/offline/package.py`, `api/app/offline/bundle.py`, `api/app/offline/defs.py`, `api/app/offline/license.py`, `api/app/offline/service.py`, `api/app/offline/trust.py`, `api/app/routers/offline.py`, `api/app/routers/system.py`, `api/app/routers/apk.py`, `api/app/entitlements.py`, `api/app/audit.py`, `api/app/notify.py`, `api/app/suppressions.py`, `api/app/findings_scope.py`, `api/app/scan_config_history.py`, `api/app/models.py`, `api/app/config.py`, `api/app/scanning/runner.py`, `api/app/scanning/retest.py`, `api/app/scanning/header_rules.py`, `api/app/scanning/wordlists.py`, `api/app/scanning/cve_feed.py`, `api/app/scanning/nuclei.py`, `api/app/scanning/checks.py`, `api/app/scanning/dispatch.py`, `api/app/apk/rules.py`, `web/src/features/system/OfflinePage.tsx`, `web/src/features/system/ScanConfigurationPage.tsx`, `web/src/features/system/SourceBadge.tsx`, `web/src/features/licensing/LicenseBanner.tsx`, `web/src/features/licensing/notice.ts`, `web/src/lib/nav.ts`, `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`

### A.4 Persyaratan nonfungsional

Persyaratan §9 berlaku untuk kedua produk. Persyaratan yang hanya mengikat Update Server ditandai Tidak berlaku di sini.

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| NFR-01 | Keamanan: tidak ada yang tidak bertanda tangan dipakai di produksi dan kunci pengembangan ditolak; TLS 1.2 atau lebih baru; token instans dienkripsi saat disimpan; pembongkaran, YAML, dan ekspresi reguler yang defensif; sumber hulu yang di-pin; tidak ada data pemindaian di Update Server. | Diimplementasikan | §7.5, §7.7, §7.8 | `api/app/offline/trust.py` (`trusted`, `problem`); `api/app/main.py` (`create_app`); `api/app/offline/online.py` (`_store_token`, `_stored_token`, `problem`); `api/app/crypto.py` (`encrypt_bytes`); `api/app/offline/bundle.py` (`verify`); `api/app/offline/defs.py` (`safe_load`) | `api/tests/test_trust.py::test_the_development_key_must_be_asked_for_and_only_in_development`; `api/tests/test_startup_guards.py::test_the_app_does_not_start_on_a_bad_key_or_the_development_vendor_key`; `api/tests/test_online_activation.py::test_the_address_must_be_https_outside_development`; `api/tests/test_offline.py::test_bundle_signature_is_checked_before_content_is_read` | Hanya bagian RiftScope. Setiap lisensi, bundel, paket, dan katalog dari vendor harus lolos verifikasi terhadap kunci tepercaya; templat Nuclei yang diunggah atau di-mount operator adalah konten operator dan tidak ditandatangani (OVR-02). Token instans disimpan terenkripsi Fernet dengan kunci yang diturunkan dari `RS_SECRET_KEY`. TLS 1.2 adalah nilai bawaan pustaka (OI-44). Tidak ada ekspresi reguler vendor yang dijalankan (DEF-07). Sumber hulu yang di-pin dan cakupan data server tidak berlaku untuk RiftScope; lihat US-TSD Lampiran A. |
| NFR-02 | Keandalan: pembaruan tidak pernah menginterupsi pemindaian yang berjalan; pembaruan yang gagal membiarkan set sebelumnya tetap aktif; instans selalu memiliki set yang valid; RiftScope tetap berfungsi dan mencoba ulang bila server tidak dapat dijangkau. | Diimplementasikan | §4.8, §8.3 | `api/app/offline/agent.py` (`tick_in_background`, `backoff_seconds`); `api/app/offline/packages.py` (`apply`, `_place`, `layer`); `api/app/scanning/runner.py` (`_run_scan`) | `api/tests/test_online_updates.py::test_a_vendor_that_cannot_be_reached_changes_nothing`; `api/tests/test_update_agent.py::test_a_failed_check_is_remembered_and_backs_off`; `api/tests/test_update_agent.py::test_the_executor_loop_makes_the_check_in_a_thread_of_its_own`; `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed` | Pemeriksaan berjalan di thread-nya sendiri, sehingga loop eksekutor tetap meneruskan kill switch dan Stop. Paket yang ditolak membiarkan rilis yang sedang dipakai, dan aturan bawaan menjadi batas bawahnya. Tidak ada pengujian otomatis yang mengaktifkan rilis selama pemindaian berjalan (OI-51). |
| NFR-03 | Sasaran kinerja: `cve-db` penuh ≤ 150 MB terkompresi, delta harian ≤ 5 MB, validasi dan aktivasi `cve-db` penuh ≤ 2 menit, pencarian CVE ≤ 5 ms pada p95, aktivasi paket aturan ≤ 10 detik. | Diimplementasikan sebagian | §8.1 | `api/app/scanning/cve_feed.py` (`CveFeed`, `load_path`) | `api/tests/test_cve_feed.py::test_the_index_gives_the_answers_a_full_pass_gave`; `api/tests/test_cve_feed.py::test_the_same_question_is_answered_once` | Setiap feed yang dimuat membangun indeks di memori pada pertanyaan pertamanya dan mengingat jawabannya; tidak ada indeks SQLite (D10), dan setiap pemindaian, uji ulang, dan analisis APK memuat seluruh berkas. Belum ada pengukuran terhadap sasaran ini pada build ini. Ukuran paket adalah urusan sisi server. |
| NFR-04 | Ketersediaan Update Server: katalog dan unduhan 99,9 % per bulan, disajikan dari CDN; pemulihan pipeline dalam 24 jam. | Tidak berlaku | — | — | — | Tidak berlaku untuk RiftScope; lihat US-TSD Lampiran A. |
| NFR-05 | Skala: 10.000 instans yang memeriksa setiap 6 jam tanpa beban berlebih; jitter dan CDN menyerap lonjakan saat rilis. | Tidak berlaku | — | — | — | Tidak berlaku untuk RiftScope; lihat US-TSD Lampiran A. Bagian RiftScope adalah jitter ±10 % pada interval pemeriksaan (`api/app/offline/agent.py` `INTERVAL_JITTER`, UPD-03). |
| NFR-06 | Privasi dan ketentuan: data diminimalkan seperti di UPD-07 dan didokumentasikan; laporan status disimpan paling lama 13 bulan; atribusi dan ketentuan pihak ketiga disertakan bersama paket dan ditampilkan di produk. | Diimplementasikan sebagian | §4.8, §6.2 | `api/app/offline/updates.py` (`report`); `web/src/features/system/OfflinePage.tsx` (`vendorContact`, `SENT`) | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back`; `web/src/features/system/OfflinePage.test.tsx::"says what the last check did, and switches automatic on only after saying what it sends"` | Data diminimalkan dan halaman menyatakan apa yang dikirim. Atribusi dan ketentuan konten pihak ketiga (termasuk pemberitahuan NVD) tidak dibaca dari paket dan tidak ditampilkan. Retensi laporan dan tinjauan hukum adalah keputusan sisi server atau bisnis (US-TSD Lampiran A; D13, D15). |
| NFR-07 | Kompatibilitas: bundel dan lisensi v1 diterima setidaknya selama dua rilis setelah v2 dirilis; jendela dukungan definisi seperti di PKG-07. | Diimplementasikan | §6.4 | `api/app/routers/offline.py` (`_import_any`); `api/app/offline/service.py` (`import_bundle_file`); `api/app/entitlements.py` (`from_license`) | `api/tests/test_definitions.py::test_a_v1_bundle_still_imports`; `api/tests/test_entitlements.py::test_licenses_from_before_editions_keep_their_meaning` | Bundel v1 dan lisensi v1 diterima pada build ini. "Dua rilis setelah v2" adalah komitmen kebijakan rilis yang tidak dapat ditunjukkan oleh satu build. Jendela dukungan adalah PKG-07 (Belum diimplementasikan). |
| NFR-08 | Keterujian: CI RiftScope menjalankan pengujian end-to-end terhadap Update Server tiruan (stub) yang mencakup pemasangan, delta, kegagalan validasi, rollback, pencabutan, penolakan hak penggunaan, impor luring, dan kesinambungan temuan. | Diimplementasikan sebagian | §8.5 | `api/tests/test_online_updates.py` (`Vendor`); `.github/workflows/ci.yml` (job `api`, langkah "Pytest") | `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back`; `api/tests/test_online_updates.py::test_a_check_applies_the_vendors_revocations`; `api/tests/test_online_updates.py::test_a_release_from_after_the_update_subscription_is_refused`; `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed`; `api/tests/test_review_store.py::test_a_cwe_added_by_an_update_keeps_the_finding_and_its_triage` | CI menjalankan Update Server tiruan di dalam proses (`httpx.MockTransport`) untuk pemasangan, pencabutan, penolakan hak penggunaan, serta penolakan tanda tangan dan hash; pengujian bundel mencakup impor luring dan kegagalan validasi; pengujian penyimpanan mencakup kesinambungan temuan. Yang tidak dicakup: delta dan rollback oleh admin, yang memang tidak ada, serta eksekusi end-to-end melalui jaringan. |

**Sumber:** `UpdateServer/docs/requirements/scan-definitions-and-updates.md` §9; `api/app/offline/trust.py`; `api/app/main.py`; `api/app/offline/online.py`; `api/app/crypto.py`; `api/app/offline/agent.py`; `api/app/offline/packages.py`; `api/app/scanning/cve_feed.py`; `api/app/offline/updates.py`; `web/src/features/system/OfflinePage.tsx`; `api/uv.lock` (httpx 0.28.1); `api/Dockerfile` (image Python 3.12); `deploy/Dockerfile.api` (image Python 3.13); `.github/workflows/ci.yml`

### A.5 Skenario penerimaan

Setiap baris menyatakan ulang skenario persyaratan §10 dalam satu baris. Status menyatakan apakah build yang didokumentasikan akan lolos skenario tersebut.

| ID Persyaratan | Persyaratan | Status | Rujukan desain | Bukti implementasi | Bukti verifikasi | Catatan |
|---|---|---|---|---|---|---|
| AC-01 | Dalam mode `automatic` dengan lisensi yang berhak, `cve-db` baru di kanal `stable` diunduh sebagai delta, diverifikasi, divalidasi, dan diaktifkan dalam satu interval; pemindaian baru mencatat set baru, pemindaian yang berjalan selesai dengan set lama, dan log audit menampilkan `definitions.activate`. | Diimplementasikan sebagian | §4.3, §4.8 | `api/app/offline/agent.py` (`claim`, `run_claimed`); `api/app/offline/updates.py` (`check`); `api/app/scanning/runner.py` (`_run_scan`) | `api/tests/test_update_agent.py::test_a_new_release_installs_without_anyone_pressing_a_button` | Terpenuhi: rilis terpasang dalam satu interval setelah verifikasi dan validasi, dan pemindaian yang berjalan mempertahankan apa yang dimuatnya saat mulai. Tidak terpenuhi: delta (yang diambil adalah paket penuh), set yang dicatat pada pemindaian (AUD-02), dan nama aksi audit (`definitions.install`). |
| AC-02 | Pada instalasi air-gapped, admin mengunggah bundel v2 yang dibangun untuk lisensi tersebut: paket yang lebih baru diverifikasi dan diaktifkan, paket yang tidak berhak dilewati dengan `entitlement`, dan tidak ada koneksi jaringan yang dicoba. | Diimplementasikan sebagian | §4.8, §4.9 | `api/app/offline/packages.py` (`import_file`, `apply`); `api/app/offline/online.py` (`base_url`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_update_agent.py::test_air_gapped_or_no_server_is_off_whatever_was_chosen` | Terpenuhi untuk aturan tanggal rilis, dan instalasi air-gapped tidak melakukan panggilan. Paket di luar daftar paket atau modul lisensi tidak ditolak oleh RiftScope (LIC-12). |
| AC-03 | Dengan `updates.until` 2027-06-30, mengimpor `cve-db` yang dirilis 2027-07-15 ditolak dengan `entitlement`; pemindaian berlanjut dengan rilis terpasang; UI menampilkan "Frozen". | Diimplementasikan sebagian | §4.8, §4.9 | `api/app/offline/packages.py` (`_install_one`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone`; `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end` | Penolakan dan pembekuan terpenuhi, dan pesannya menyatakan bahwa paket dirilis setelah langganan berakhir. Tidak ada status "Frozen" (UPD-06, UI-02). |
| AC-04 | Seperti AC-03, dengan jam sistem dimundurkan ke 2027-06-01: hasilnya sama, karena hanya tanggal bertanda tangan yang diperhitungkan. | Diimplementasikan | §4.9, §7.5 | `api/app/offline/packages.py` (`_install_one`) | Tidak ada pengujian otomatis yang mengubah jam untuk impor paket; `api/tests/test_offline.py::test_clock_set_back_does_not_revive_a_license` mencakup lisensi | Aturan ini membandingkan `released_at` bertanda tangan milik paket dengan akhir pembaruan bertanda tangan milik lisensi; tidak ada jam yang dibaca (OI-51). |
| AC-05 | Seperti AC-03, dalam mode `automatic`: setelah vendor memperbarui lisensi, agen mengambilnya, lalu memasang `cve-db` terbaru, sebagai paket penuh bila tidak ada rantai delta yang menutup kesenjangannya. | Diimplementasikan | §4.8, §4.9 | `api/app/offline/updates.py` (`check`, `_refresh_license`, `_entitled`) | `api/tests/test_update_agent.py::test_a_renewed_license_arrives_with_an_automatic_check`; `api/tests/test_online_updates.py::test_a_renewed_license_arrives_with_the_check` | Lisensi diperbarui sebelum katalog dibaca, dan akhir pembaruan yang baru berlaku dalam pemeriksaan yang sama. Paket selalu penuh. Tidak ada satu pengujian pun yang menggabungkan pembaruan lisensi dengan pemasangan rilis yang sebelumnya ditolak (OI-51). |
| AC-06 | Paket yang tanda tangannya atau hash salah satu berkasnya tidak lolos verifikasi ditolak (`signature` atau `hash`); tidak ada yang masuk ke penyimpanan, set sebelumnya tetap berlaku, dan entri audit serta notifikasi admin dibuat. | Diimplementasikan sebagian | §4.8, §4.10, §7.6 | `api/app/offline/packages.py` (`_install_one`, `_refusal`); `api/app/offline/agent.py` (`audit_results`) | `api/tests/test_definitions.py::test_a_bundle_signed_with_another_key_is_refused`; `api/tests/test_definitions.py::test_a_tampered_package_is_refused`; `api/tests/test_online_updates.py::test_a_download_that_is_not_the_listed_file_is_refused_on_its_own` | Semua terpenuhi kecuali notifikasi admin (AUD-04). |
| AC-07 | Bila vendor mencabut `web-rules` yang aktif, pengambilan katalog berikutnya mengaktifkan kembali rilis tersimpan terbaru yang tidak dicabut, admin diberi notifikasi, dan `definitions.rollback` dicatat dengan "revoked by vendor"; instalasi air-gapped menerapkannya bersama bundel berikutnya mana pun. | Diimplementasikan sebagian | §4.8, §7.6 | `api/app/offline/packages.py` (`_withdraw`, `withdraw`); `api/app/offline/agent.py` (`audit_results`) | `api/tests/test_online_updates.py::test_a_check_applies_the_vendors_revocations`; `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back` | Fallback terpenuhi secara daring maupun melalui bundel, hingga ke aturan bawaan bila tidak ada rilis yang tersimpan. Kejadian ini dicatat sebagai `definitions.revoked`, beserta alasan dari vendor dan versi yang kini dipakai (OI-46). Tidak ada notifikasi yang dikirim. |
| AC-08 | Paket yang lolos pemeriksaan tanda tangan tetapi gagal dalam uji mandiri fixture tidak diaktifkan; status menampilkan Update failed: validation, dan kode galatnya dikirim ke Update Server. | Belum diimplementasikan | §4.8, §10 (LIM-37) | `api/app/offline/packages.py` (`_validate`); `api/app/offline/updates.py` (`report`) | `api/tests/test_definitions.py::test_content_that_cannot_be_read_is_not_installed` (hanya kegagalan penguraian) | Fixture tidak dijalankan (DEF-10), sehingga paket semacam itu akan terpasang. Konten yang tidak dapat diurai ditolak dengan `validation`, dan kodenya dilaporkan ke server. |
| AC-09 | Admin menaikkan `hdr.content-security-policy` menjadi `high`; pembaruan `web-rules` yang hanya mengubah deskripsi dan CVSS mempertahankan `high` dan menerapkan sisanya tanpa penanda drift; perubahan tingkat keparahan oleh vendor akan memunculkan penanda tersebut. | Diimplementasikan | §4.8 | `api/app/scanning/header_rules.py` (`merged`, `drift`) | `api/tests/test_definitions.py::test_an_override_keeps_its_fields_and_follows_the_vendor_on_the_rest` | Pengujian tersebut adalah skenario ini. Aturan ini memakai kunci `content-security-policy`, bukan `hdr.content-security-policy` (DEF-03). |
| AC-10 | Dengan engine di bawah `min_engine` sebuah paket, katalog menawarkan versi kompatibel terbaru, atau tidak menawarkan apa pun di luar jendela dukungan, dan UI menyatakan bahwa pemutakhiran engine diperlukan. | Diimplementasikan sebagian | §4.8, §6.4 | `api/app/offline/updates.py` (`check`); `api/app/offline/packages.py` (`_install_one`) | `api/tests/test_definitions.py::test_what_refuses_a_package_leaves_the_others_alone` | RiftScope mengirim versinya (`X-RiftScope-Engine`) dan server yang memilih. Paket yang tidak kompatibel ditolak dengan `engine` dan "Upgrade RiftScope to receive newer definitions", yang ditampilkan per paket. Tidak ada pesan di-luar-jendela (PKG-07). |
| AC-11 | Dengan `cve-db` sequence 412 terpasang, mengimpor sequence 405 ditolak dengan `downgrade`, kecuali berupa rollback admin yang diaudit (ACT-06). | Diimplementasikan | §4.8 | `api/app/offline/packages.py` (`_standing`) | `api/tests/test_definitions.py::test_an_older_release_is_refused_and_a_withdrawn_one_falls_back` | Pengecualian rollback tidak ada (ACT-06). |
| AC-12 | Laporan yang dihasilkan mencantumkan set definisi setiap pemindaian dan analisis APK yang disertakan, dan setiap temuan CVE menampilkan versi `cve-db` yang mencocokkannya. | Belum diimplementasikan | §4.7, §10 (LIM-29) | Tidak ada | Tidak ada pengujian otomatis | Bergantung pada AUD-02 dan UI-04. |
| AC-13 | Tanpa lisensi terpasang, instans berjalan dengan baseline, pembaruan daring tidak tersedia, dan impor berkas ditolak dengan `entitlement`. | Diimplementasikan | §4.8, §4.9 | `api/app/entitlements.py` (`EDITION_FEATURES`, `require_feature`); `api/app/routers/offline.py` (`import_bundle`, `check_for_updates`) | `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end`; `api/tests/test_online_updates.py::test_only_an_admin_with_a_license_for_updates_checks` | Kode penolakannya adalah `feature` (`content.updates`), bukan `entitlement` (OI-41). Baseline-nya berupa konstanta di kode (ACT-07). |
| AC-14 | Dalam mode `automatic`, permintaan ke Update Server yang direkam hanya memuat field UPD-07. | Diimplementasikan | §4.8, §6.2, §7.7 | `api/app/offline/updates.py` (`check`, `report`); `api/app/offline/online.py` (`register`) | `api/tests/test_update_agent.py::test_a_new_release_installs_without_anyone_pressing_a_button`; `api/tests/test_online_updates.py::test_a_check_installs_what_the_catalog_offers_and_reports_back` | Pengujian memeriksa kunci laporan status dan registrasi. Berdasarkan pembacaan kode, permintaan lisensi dan paket hanya membawa token bearer, dan permintaan katalog membawa token bearer serta header engine. Laporan menambahkan `mode` (OI-45). |
| AC-15 | Pembaruan `cve-db` yang mengubah CWE sebuah CVE memperbarui temuan banner yang sama pada pemindaian berikutnya: tidak ada temuan kedua, riwayat dipertahankan. | Diimplementasikan | §4.3 | `api/app/scanning/checks.py` (`check_banner_disclosure`); `api/app/scanning/runner.py` (`_find_existing`) | Tidak ada pengujian otomatis untuk kasus persis ini; `api/tests/test_review_store.py::test_a_cwe_added_by_an_update_keeps_the_finding_and_its_triage` mencakup perubahan CWE pada temuan Nuclei | Sidik temuan banner tidak memuat CWE milik CVE (param `banner:<product>`, CWE tetap), sehingga sidiknya tidak berubah. Mekanismenya bukan `rule_ref` (FND-01; OI-51). |
| AC-16 | Aturan supresi menandai temuan header sebagai positif palsu; setelah pembaruan `web-rules` mengubah redaksi judul aturan tersebut, temuan baru untuk header yang sama-sama tidak ada juga disupresi. | Belum diimplementasikan | §4.3, §10 (LIM-30) | Tidak ada: `api/app/suppressions.py` (`_describes`) mencocokkan judul yang persis sama | Tidak ada pengujian otomatis | Temuan dengan judul yang diubah tidak cocok dengan aturan tersebut (FND-03). |

**Sumber:** `UpdateServer/docs/requirements/scan-definitions-and-updates.md` §10; `api/app/offline/agent.py`; `api/app/offline/updates.py`; `api/app/offline/packages.py`; `api/app/offline/online.py`; `api/app/entitlements.py`; `api/app/routers/offline.py`; `api/app/scanning/header_rules.py`; `api/app/scanning/checks.py`; `api/app/scanning/runner.py`; `api/app/suppressions.py`

### A.6 Ringkasan cakupan

#### A.6.1 Jumlah per status

| Kelompok | Jumlah ID | Diimplementasikan | Diimplementasikan sebagian | Belum diimplementasikan | Tidak berlaku |
|---|---|---|---|---|---|
| DEF: format definisi | 10 | 3 | 4 | 3 | 0 |
| PKG: paket, versi, dan penandatanganan | 9 | 2 | 5 | 2 | 0 |
| UPD: agen pembaruan | 11 | 4 | 4 | 3 | 0 |
| ACT: aktivasi, rollback, dan pemindaian | 8 | 2 | 4 | 2 | 0 |
| LIC: lisensi dan hak penggunaan | 12 | 6 | 4 | 2 | 0 |
| OVR: konfigurasi dan override operator | 7 | 2 | 5 | 0 | 0 |
| OFF: luring dan terisolasi penuh | 5 | 3 | 0 | 2 | 0 |
| UI: antarmuka pengguna | 6 | 3 | 1 | 2 | 0 |
| AUD: asal-usul, audit, dan notifikasi | 4 | 1 | 1 | 2 | 0 |
| FND: kesinambungan temuan | 4 | 0 | 3 | 1 | 0 |
| **Persyaratan §7, total** | **76** | **26** | **31** | **19** | **0** |
| NFR: persyaratan nonfungsional | 8 | 3 | 3 | 0 | 2 |
| AC: skenario penerimaan | 16 | 7 | 6 | 3 | 0 |
| Invarian yang tidak dapat ditawar | 4 | 4 | 0 | 0 | 0 |

Menurut prioritas, 60 persyaratan must (M) di §7 terdiri atas 24 Diimplementasikan, 29 Diimplementasikan sebagian, dan 7 Belum diimplementasikan (DEF-07, ACT-06, UI-02, UI-04, AUD-02, AUD-04, FND-03). Dari 14 persyaratan should (S), 2 Diimplementasikan, 2 Diimplementasikan sebagian, dan 10 Belum diimplementasikan. Kedua persyaratan could (C) (UPD-11, OFF-05) Belum diimplementasikan.

#### A.6.2 Pemeriksaan ID

Sebuah skrip `python3` membaca dokumen persyaratan dan lampiran ini. Skrip mengambil ID §7 dari penanda tebal `**<ID> (M|S|C)**`, ID §9 dari penanda tebal `**NFR-NN`, dan ID §10 dari kolom pertama tabelnya. Skrip kemudian mengambil ID di kolom pertama setiap baris A.3 sampai A.5.

- Dokumen persyaratan: 76 ID di §7 (DEF 10, PKG 9, UPD 11, ACT 8, LIC 12, OVR 7, OFF 5, UI 6, AUD 4, FND 4), 8 di §9, dan 16 di §10, tanpa pengulangan.
- Lampiran ini: 100 baris di A.3 sampai A.5, 100 ID yang berbeda.
- Tidak ada yang hilang, tidak ada yang berlebih, dan tidak ada yang berulang. Hasil: lulus.
- Prioritas yang ditampilkan untuk setiap ID §7 sesuai dengan dokumen persyaratan (60 M, 14 S, 2 C).

#### A.6.3 Celah terpenting

1. **Tidak ada asal-usul pada hasil.** Tidak ada set definisi yang disimpan pada pemindaian atau analisis APK, dan tidak ada rujukan aturan pada temuan; laporan juga tidak menampilkan keduanya (AUD-02, UI-04, AC-12, LIM-29; ID set dari PKG-05 hanya ada di laporan status). Tidak seorang pun dapat mengetahui kemudian rilis mana yang menghasilkan suatu hasil.
2. **Tidak ada identitas aturan yang stabil untuk temuan dan aturan positif palsu.** Temuan mempertahankan identitasnya saat CWE berubah melalui mekanisme lain (FND-01), tetapi aturan supresi masih mencocokkan judul yang persis sama (FND-03). Vendor yang mengubah redaksi judul sebuah aturan memunculkan kembali temuan yang telah ditandai positif palsu (AC-16, LIM-30).
3. **Tidak ada rollback oleh admin dan tidak ada pinning.** Rilis tersimpan hanya berfungsi sebagai fallback setelah pencabutan oleh vendor (ACT-06, UPD-10, LIM-28). Rilis buruk yang belum dicabut vendor hanya dapat digantikan oleh rilis yang lebih baru.
4. **Tidak ada uji mandiri sebelum aktivasi.** Fixture tidak dijalankan dan indeks CVE tidak dibangun saat pemasangan (DEF-10, ACT-02, AC-08, LIM-37). Paket yang dapat diurai tetapi memuat aturan yang salah tetap terpasang; pengaman yang tersisa adalah pipeline vendor dan pencabutan.
5. **Tidak ada status definisi untuk pengguna dan tidak ada notifikasi.** Tidak ada status Out of date atau Frozen, tidak ada badge atau banner untuk setiap pengguna, dan tidak ada notifikasi tentang kegagalan, pencabutan, keusangan, atau berakhirnya langganan (UPD-06, UI-02, AUD-04, LIC-08, LIM-38). Pembaruan yang gagal saat tidak ada yang mengamati hanya terlihat di halaman Admin.
6. **Konten deteksi masih berada di kode.** Enam dari sembilan kind dan dua dari tujuh paket tidak dibaca: pola rahasia, signature pustaka dan halaman, katalog pemeriksaan, taksonomi, dan panduan remediasi hanya berubah bersama rilis RiftScope (DEF-02, DEF-07, DEF-08, PKG-01, LIM-21, LIM-39).
7. **Uji ulang dapat menutup temuan yang aturannya telah dinonaktifkan atau dihapus** (FND-04, OI-48). Pemindaian menangani kasus ini; uji ulang atas temuan header tidak.
8. **Satu himpunan kunci untuk lisensi dan konten.** Tidak ada kunci root atau daftar kunci (PKG-09, LIM-32); merotasi kunci vendor berarti menandatangani ulang lisensi dan konten sekaligus.
9. **Hak penggunaan di sisi klien masih kasar.** RiftScope menegakkan fitur `content.updates` dan aturan tanggal rilis, tetapi tidak menegakkan daftar paket atau modul lisensi; untuk itu RiftScope bergantung pada Update Server (LIC-03, LIC-12, AC-02).

**Sumber:** lampiran ini (A.3 sampai A.5); `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§7, §9, §10)

### A.7 Butir terbuka Lampiran A

Butir terbuka yang muncul saat menyusun lampiran ini dicantumkan di Lampiran C sebagai OI-38 sampai OI-51.

## Lampiran B. Glosarium

| Istilah | Definisi |
|---|---|
| Aktivasi (activation) | Pengikatan lisensi ke satu instalasi. Permintaan aktivasi dari instalasi dikirim ke vendor, yang mengembalikan kunci aktivasi; instalasi yang dapat menjangkau Update Server dapat melakukan hal yang sama dengan **Activate online**. Lisensi yang mewajibkan aktivasi berfungsi selama 30 hari setelah pertama kali dipasang |
| Kunci aktivasi (activation key) | Lisensi yang ditandatangani ulang oleh vendor dengan `instance` diisi satu instalasi, dikirim sebagai kunci `RSK1-…` dan sebagai berkas `.riftlicense` |
| Permintaan aktivasi (activation request) | Teks `RSR1-…` yang dihasilkan instalasi untuk aktivasi luring. Teks ini tidak ditandatangani; CRC-32 menangkap salah ketik |
| Kontrol admisi (admission control) | Batas jumlah permintaan yang dilayani satu proses API pada saat yang sama, dengan antrean terbatas dan jawaban `503` di luar batas itu (`app.admission`) |
| Terisolasi penuh dari jaringan (air-gapped) | Instalasi tanpa jalur ke vendor. `RS_AIR_GAPPED=true` menandainya: RiftScope kemudian tidak melakukan panggilan ke Update Server dan menolak model AI yang di-hosting |
| Token API (API token) | Token bearer pribadi (`rs_…`) yang memungkinkan otomasi bertindak sebagai pemiliknya, secara opsional hanya-baca, dan tidak pernah dapat menyetujui atau memberi izin |
| apktool | Dekompiler pihak ketiga untuk resource dan manifes Android, dijalankan dalam analisis mendalam APK |
| Analisis mendalam APK (APK deep analysis) | Tahap-tahap latar setelah unggahan APK: MobSF, dekompilasi dengan jadx dan apktool, serta tinjauan kode oleh AI |
| Argon2id | Fungsi hashing kata sandi yang intensif memori (memory-hard); RiftScope melakukan hashing kata sandi dengannya |
| Log audit (audit log) | Catatan berantai hash dan hanya-tambah (append-only) atas tindakan yang relevan bagi keamanan (§7.6) |
| Gerbang otorisasi (authorization gate) | Satu-satunya titik keputusan (`app.gate`) apakah sebuah target boleh ditindaklanjuti: ready, terverifikasi, berada dalam proyek aktif dengan RoE bertanda tangan, dan di dalam jendela otorisasi |
| Jendela otorisasi (authorization window) | Waktu mulai dan berakhir sebuah proyek; target-targetnya hanya boleh dipindai di dalam rentang tersebut |
| Bundel (bundle) | Arsip `.riftbundle` bertanda tangan berisi konten definisi yang diimpor sebagai berkas. Versi 1 membawa feed konten; versi 2 membawa paket definisi yang dibangun untuk satu lisensi |
| Katalog (catalog) | Daftar rilis definisi dari Update Server yang ditawarkan kepada sebuah instalasi; formatnya ada di US-TSD §6 |
| Client viewer | Peran `ClientViewer`: disematkan ke satu organisasi, dengan akses hanya-baca ke proyek, temuan, laporan, dan dokumen organisasi tersebut |
| Penanda tanggal tertinggi (clock high-water mark) | Tanggal terakhir yang pernah diamati sebuah instalasi (`system_state.clock_high_water`); kedaluwarsa lisensi dinilai terhadap tanggal yang lebih akhir antara penanda ini dan jam dinding |
| Community | Edisi yang dijalankan instalasi bila tidak ada lisensi yang berlaku: 2 seat penguji, 5 target aktif, 1 pemindaian bersamaan |
| Tunnel `CONNECT` | Metode HTTP yang dipakai klien untuk meminta tunnel TCP mentah kepada proxy, digunakan untuk HTTPS; proxy kemudian hanya melihat host dan port |
| Kontainer (`C-NN`) | Layanan dalam penerapan compose: `C-01 db`, `C-02 api`, `C-03 worker`, `C-04 mobsf`, `C-05 web` |
| CSP | Content Security Policy: header respons yang membatasi apa yang boleh dimuat dan dijalankan oleh halaman web |
| CSRF | Cross-site request forgery (pemalsuan permintaan lintas situs): halaman asing yang membuat peramban mengirim permintaan pengubah status dengan cookie pengguna |
| Dead-man's switch | Eksekutor yang mengakhiri sendiri pemindaian yang sedang dijalankannya bila tidak dapat membaca kill switch dan permintaan berhenti selama `RS_SCAN_SIGNAL_GRACE_SECONDS` |
| Definisi (definitions) | Konten deteksi yang berubah tanpa rilis kode: daftar probe, aturan header keamanan, templat Nuclei, basis data CVE, dan klasifikasi aturan APK |
| Paket definisi (definition package) | Satu domain konten yang berversi dan bertanda tangan (`cve-db`, `web-rules`, `probe-lists`, `apk-rules`, `nuclei-templates`), dipasang dari bundel v2 atau dari Update Server |
| Pengujian destruktif (destructive testing) | Pengujian yang mengubah data atau menyerang target (injeksi, brute force, penyalahgunaan unggahan). Pengujian ini memerlukan otorisasi destruktif dua kunci; di build ini kelas-kelasnya masih berupa stub |
| Kunci pengembangan (development key) | Kunci vendor Ed25519 yang pasangan privatnya ada di repositori (`deploy/dev-keys/`); hanya dipercaya di lingkungan pengembangan, atas permintaan |
| DNS rebinding | Serangan yang membuat sebuah nama di-resolve ke alamat yang diizinkan saat diperiksa dan ke alamat internal saat koneksi dibuat; dicegah dengan hanya terhubung ke alamat yang telah diperiksa |
| Edisi (edition) | Himpunan fitur dan batas dari lisensi: Community, Standard, Professional, atau Enterprise |
| Kebijakan lalu lintas keluar (egress policy) | Aturan yang menolak secara bawaan dan memutuskan setiap koneksi pemindaian: host, port, jendela otorisasi, dan alamat hasil resolve (`app.scanning.policy`) |
| Proxy keluar (egress proxy) | Forward proxy per pemindaian yang wajib dilalui lalu lintas Nuclei dan ZAP, dengan menerapkan kebijakan lalu lintas keluar (`app.scanning.egress_proxy`); disebut juga proxy ruang lingkup (scope proxy) |
| Mode embedded (embedded mode) | `RS_SCAN_WORKER=embedded`: proses API menjalankan pemindaian di thread-nya sendiri |
| Hak penggunaan (entitlement) | Apa yang diizinkan oleh lisensi yang berlaku: fitur dan batas, dihitung di `app.entitlements` |
| Bukti (evidence) | Kutipan permintaan dan respons yang disimpan bersama temuan, diredaksi sebelum disimpan |
| Eksekutor (eksekutor pemindaian, scan executor) | Proses yang menjalankan pemindaian: `C-03 worker` dalam mode eksternal, `C-02 api` dalam mode embedded |
| Mode eksternal (external mode) | `RS_SCAN_WORKER=external`: API hanya memasukkan pemindaian yang disetujui ke antrean dan worker yang menjalankannya |
| Fernet | Format enkripsi simetris terautentikasi (AES-128-CBC dengan HMAC-SHA256) dari pustaka `cryptography`; dipakai untuk rahasia tersimpan |
| Temuan (finding) | Masalah keamanan yang dicatat untuk sebuah target oleh pemindaian, analisis APK, atau seseorang, beserta tingkat keparahan, status, dan bukti |
| Sidik (fingerprint) | Identitas temuan yang dipakai untuk mencocokkannya antar-eksekusi; uji ulang membandingkan berdasarkan sidik ini |
| Pemindaian Focus (focus scan) | Profil pemindaian yang dibatasi pada fungsi yang disetujui dari spesifikasi API yang diunggah |
| Prinsip empat mata (four-eyes rule) | Ketentuan bahwa orang kedua harus menyetujui: selalu untuk surat kepemilikan, dan untuk pemindaian bila kebijakan `second_approver` memintanya |
| Masa tenggang (grace period) | Jumlah hari lisensi yang kedaluwarsa tetap berfungsi (bawaan 14) sebelum instalasi berjalan sebagai Community |
| Rantai hash (hash chain) | Urutan yang hash setiap entrinya mencakup hash entri sebelumnya, sehingga mengubah satu entri memutus setiap tautan sesudahnya |
| Heartbeat | Baris yang ditulis eksekutor ke `scan_executors` pada setiap polling, yang menunjukkan bahwa eksekutor itu masih hidup |
| HKDF | Fungsi penurunan kunci berbasis HMAC (RFC 5869); RiftScope menurunkan kunci enkripsinya dari `RS_SECRET_KEY` dengan HKDF-SHA256 |
| Rute khusus manusia (human-only route) | Rute yang menolak permintaan yang diautentikasi dengan token API (`app.deps.require_human`) |
| ID instalasi (installation id) | Pengenal satu instalasi RiftScope, `rsi_` diikuti 32 karakter heksadesimal |
| Intensitas (intensity) | Seberapa keras sebuah pemindaian bekerja: `passive`, `active`, atau `thorough` (`safe` dibaca sebagai `active`); intensitas menentukan laju permintaan bawaan |
| jadx | Dekompiler pihak ketiga dari bytecode Android ke Java, dijalankan dalam analisis mendalam APK |
| Kill switch (penghenti darurat) | Penghentian global seluruh pemindaian, disimpan di `system_state` dan diperiksa sebelum setiap permintaan |
| Lisensi (license) | Dokumen bertanda tangan yang menyatakan edisi, masa berlaku, batas, dan tanggal, dipasang sebagai berkas `.riftlicense` atau kunci lisensi `RSK1-…` |
| Kunci lisensi (license key) | Lisensi dalam bentuk satu teks yang dapat ditempelkan, `RSK1-…`, yang membawa payload bertanda tangan yang sama dengan berkasnya |
| MobSF | Mobile Security Framework, program pihak ketiga yang dijalankan `C-04 mobsf` untuk analisis mendalam APK |
| Target aplikasi seluler (mobile app target) | Target yang dianalisis dari APK-nya; target ini tidak memiliki alamat dan tidak pernah dipindai melalui jaringan |
| Pagar nonce (nonce fence) | Pembatas acak per panggilan di sekitar data tidak tepercaya dalam prompt AI, yang menurut instruksi kepada model harus diperlakukan hanya sebagai data |
| Nuclei | Pemindai pihak ketiga berbasis templat yang dijalankan eksekutor melalui proxy keluar |
| Penyaring templat Nuclei (Nuclei template screen) | Pemeriksaan (`app.scanning.nuclei_screen`) yang hanya menyerahkan kepada Nuclei templat yang semata-mata memakai HTTP, ke port dalam ruang lingkup, dengan metode yang diizinkan |
| OIDC | OpenID Connect: protokol single sign-on yang didukung RiftScope, dengan alur authorization code dan PKCE |
| Organisasi (organization) | Organisasi klien yang memiliki proyek; staf dapat disematkan ke satu organisasi, dan client viewer wajib disematkan |
| Verifikasi kepemilikan (ownership verification) | Bukti bahwa target boleh diases: record DNS TXT, berkas tantangan well-known, atau surat bertanda tangan yang disetujui orang kedua |
| Izin (permission) | Kemampuan bernama yang diperiksa oleh kode, seperti `scans:run` atau `audit:read` |
| PKCE | Proof Key for Code Exchange (RFC 7636), yang mengikat kode otorisasi OIDC ke klien yang memintanya; RiftScope memakai metode `S256` |
| Preflight | Pemeriksaan teraudit yang menanyakan kepada gerbang otorisasi apakah sebuah target dapat ditindaklanjuti, tanpa mengirim lalu lintas |
| Profil (profile) | Cakupan sebuah pemindaian: `quick` (hanya temuan High dan Critical), `full`, atau `focus` |
| Proyek (project) | Penugasan untuk satu organisasi, dengan RoE, jendela otorisasi, tingkat kekritisan, dan target-targetnya; status `draft`, `active`, atau `closed` |
| Usulan (proposal) | Saran tersimpan dari agen AI (misalnya triase, remediasi, teks laporan, rencana pemindaian, tinjauan kode APK) yang disetujui atau ditolak seseorang |
| Token baca-saja (read-only token) | Token API yang hanya boleh membuat permintaan `GET`, `HEAD`, dan `OPTIONS` |
| Redaksi (redaction) | Penggantian rahasia atau data pribadi dalam teks yang terekam dengan placeholder bertipe seperti `[REDACTED:bearer_token]` |
| Anggaran permintaan (request budget) | Jumlah maksimum permintaan yang boleh dikirim satu pemindaian (`max_requests_per_scan`) |
| Uji ulang (retest) | Menjalankan kembali pemeriksaan di balik satu temuan untuk melihat apakah temuan itu masih ada |
| Pencabutan (revocation, definisi) | Penarikan sebuah rilis definisi oleh vendor; instalasi kemudian beralih ke rilis tersimpan terbaru |
| Penerimaan risiko (risk acceptance) | Keputusan tercatat yang hanya dapat dibuat manusia untuk menerima risiko sebuah temuan hingga suatu tanggal |
| RoE (Rules of Engagement) | Dokumen bertanda tangan yang mengotorisasi asesmen sebuah proyek; dokumen ini harus tersimpan sebelum target mana pun dapat ditindaklanjuti |
| Peran (role) | Salah satu dari `Admin`, `Lead`, `Tester`, `Developer`, dan `ClientViewer`, masing-masing dengan himpunan izin yang tetap |
| Pemindaian (scan) | Satu eksekusi mesin pemindai terhadap sebuah target, dari rencana dan persetujuan hingga berakhir (`completed`, `failed`, `killed`, `cancelled`, `rejected`, atau `blocked`) |
| Konfigurasi pemindaian (scan configuration) | Pengaturan pemindaian global yang disimpan di basis data (laju, anggaran, konkurensi, engine, kebijakan persetujuan), diedit di **System → Scan configuration** |
| Rencana pemindaian (scan plan) | Uraian deterministik tentang apa yang akan dilakukan sebuah pemindaian (pemeriksaan, laju, anggaran), yang ditampilkan kepada penyetuju |
| Jadwal (schedule) | Persetujuan tetap untuk menjalankan rencana pemindaian pada waktu yang ditentukan, dalam UTC |
| Ruang lingkup pengujian (scope) | Apa yang boleh dijangkau pemindaian: nama host target, port milik target ditambah 80 dan 443, di dalam jendela otorisasi proyek |
| Seat (kuota pengguna; tester seat) | Pengguna yang dapat menjalankan pemindaian (`Admin`, `Lead`, `Tester`), yang dihitung terhadap lisensi |
| Versi sesi (session version) | Penghitung per pengguna yang dibawa dalam token sesi; menaikkannya mencabut semua sesi pengguna |
| SSRF | Server-side request forgery: membuat server mengirim permintaan ke tujuan pilihan penyerang, seperti layanan internal |
| STRIDE | Klasifikasi ancaman: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege |
| Aturan supresi (suppression rule) | Aturan positif palsu yang menandai temuan baru yang cocok sebagai positif palsu dalam cakupannya, tetapi tidak pernah dengan sendirinya menandai temuan High atau Critical |
| Target | Alamat dalam sebuah proyek yang akan diases (aplikasi web, API, atau host), atau aplikasi seluler yang dianalisis dari APK-nya |
| Pengaturan pemindaian target (target scan settings) | Pengaturan per target: path yang dikecualikan, header tambahan, plafon laju, dan sertifikat yang diterima |
| Akar kepercayaan (trust root) | Himpunan kunci publik vendor yang dipercaya untuk memverifikasi lisensi dan bundel (`app.offline.trust`) |
| Otorisasi destruktif dua kunci (two-key destructive authorization) | Izin destruktif proyek ditambah opt-in dari pemindaian itu sendiri, keduanya wajib ada sebelum permintaan apa pun yang mengubah status |
| Agen pembaruan (update agent) | Komponen yang menentukan kapan RiftScope memeriksa Update Server untuk definisi: `off`, `manual`, atau `automatic` (`app.offline.agent`) |
| Update Server | Layanan sisi vendor yang membangun, menandatangani, dan mendistribusikan definisi serta menerbitkan lisensi (US-TSD) |
| Kunci vendor (vendor key) | Pasangan kunci Ed25519 milik vendor; bagian privatnya tetap di tangan vendor (KMS atau HSM), sedangkan bagian publiknya memverifikasi di RiftScope |
| Tantangan well-known (well-known challenge) | Berkas token `/.well-known/riftscope-challenge.txt` yang dipakai untuk verifikasi kepemilikan |
| Worker (proses latar) | `C-03 worker`, proses yang dijalankan dengan `python -m app.worker` dan menjalankan pemindaian, jadwal, serta analisis mendalam APK dalam mode eksternal |
| ZAP | Pemindai web pihak ketiga; RiftScope menjalankan pemindaian pasifnya, satu proses per pemindaian, melalui proxy keluar |

**Sumber:** `api/app/rbac.py`, `api/app/enums.py`, `api/app/gate.py`, `api/app/offline/license.py`, `api/app/offline/licensekey.py`, `api/app/offline/agent.py`, `api/app/offline/packages.py`, `api/app/scanning/policy.py`, `api/app/scanning/settings.py`, `api/app/scanning/target_settings.py`, `api/app/suppressions.py`, `api/app/redaction.py`, `api/app/ai/prompts.py`, `README.md`, `docs/licensing.md`, `deploy/README.md`

## Lampiran C. Butir terbuka dan ketidaksesuaian

Butir terbuka untuk seluruh dokumen: OI-01 sampai OI-19 diangkat saat menulis §1–§6, OI-20 sampai OI-37 saat menulis §7–§10 serta Lampiran B dan D, dan OI-38 sampai OI-51 saat menyusun Lampiran A. OI-52 dan OI-53 diangkat oleh tinjauan independen atas §7–§10 dan Lampiran A–D. Butir yang diangkat kemudian melanjutkan urutan ini. Butir yang diselesaikan oleh perubahan kode di kemudian hari tetap memakai ID-nya dan berjenis Terselesaikan.

| ID | Jenis | Deskripsi | Sumber | Tindakan yang disarankan |
|---|---|---|---|---|
| OI-01 | Ketidaksesuaian | `deploy/Dockerfile.api` mengatur `RS_AIR_GAPPED=true` di dalam image. Berkas compose Coolify membangun image tersebut dan tidak menimpanya, sehingga di Coolify **Activate online**, **Check for updates**, pembaruan otomatis, dan `RS_AI_MODE=anthropic` semuanya tidak tersedia. Komentar di berkas Coolify dan README deploy ("Deploy on Coolify") menyatakan bahwa fitur-fitur itu berfungsi setelah `RS_UPDATE_SERVER_URL` atau `RS_AI_MODE` diatur | `deploy/Dockerfile.api`, `deploy/docker-compose.coolify.yml`, `deploy/README.md`, `api/app/offline/online.py` (`base_url`), `api/app/ai/providers/__init__.py` (`current_mode`) | Atur `RS_AIR_GAPPED: "false"` (atau teruskan nilainya) di berkas Coolify, atau perbaiki komentarnya; konfirmasi pada penerapan Coolify yang berjalan |
| OI-02 | Celah | Provider AI yang di-hosting mengimpor paket opsional `anthropic`, yang tidak ada di `api/pyproject.toml` maupun `api/uv.lock`; tidak satu pun image API memasangnya, sehingga `RS_AI_MODE=anthropic` gagal pada panggilan pertama ("the 'anthropic' package is required"). README deploy menawarkan mode ini | `api/pyproject.toml`, `api/uv.lock`, `api/app/ai/providers/anthropic.py`, `deploy/README.md` | Tambahkan dependensinya, atau dokumentasikan bahwa mode yang di-hosting memerlukan image khusus |
| OI-03 | Ketidaksesuaian | Dengan worker eksternal, C-02 tetap mengirim lalu lintas ke target: uji ulang (thread di proses API), uji login, dan pemeriksaan kepemilikan well-known. README deploy ("Network posture") dan komentar `compose.yaml` menempatkan lalu lintas keluar ke target di tempat engine berjalan dan menyarankan firewall hanya untuk kontainer itu | `api/app/scanning/retest.py` (`launch_retest`), `api/app/routers/findings.py`, `api/app/routers/targets.py` (`test_target_auth`), `api/app/verification.py`, `deploy/README.md`, `compose.yaml` | Dokumentasikan lalu lintas keluar C-02 ke target di RS-AM (alur jaringan, hardening), atau rutekan uji ulang dan uji login melalui eksekutor |
| OI-04 | Pertanyaan | Kedua Dockerfile API berbeda: Python 3.12 dibandingkan 3.13; `USER` dibandingkan entrypoint yang melepaskan hak root; uvicorn tanpa dan dengan `exec`; nilai bawaan image `RS_ENV=production`, `RS_AIR_GAPPED=true`, `UV_OFFLINE=1` hanya ada di image deploy. `api/Dockerfile` menyatakan bahwa dirinya "Mirrors deploy/Dockerfile.api" | `api/Dockerfile`, `deploy/Dockerfile.api` | Tentukan image mana yang menjadi build acuan dan selaraskan yang lain, atau catat perbedaannya sebagai hal yang disengaja |
| OI-05 | Celah | MobSF ditarik sebagai `opensecurity/mobile-security-framework-mobsf:latest`, tanpa pin. Build tidak dapat direproduksi, dan rilis MobSF dapat mengubah perilaku REST yang diandalkan `api/app/apk/mobsf.py` (ditulis untuk MobSF 4.x) | `compose.yaml`, `deploy/docker-compose.coolify.yml`, `api/app/apk/mobsf.py`, `docs/review-2026-11-12.md` §4 | Pin satu versi atau digest dan uji di job smoke CI |
| OI-06 | Celah | Celah pengujian invarian: tidak ada pengujian yang menguji constraint CHECK basis data (`ck_target_ready_verified`, `ck_project_active_has_roe`, `ck_project_destructive_requires_roe`) secara langsung, hanya melalui API; tidak ada pengujian yang memastikan bahwa `api/app/ai/` tidak dapat mengimpor atau menjangkau transport pemindaian, proxy ruang lingkup, atau engine | `api/app/models.py`, `api/app/ai/`, `api/tests/` | Tambahkan pengujian constraint dan pengujian batas impor |
| OI-07 | Celah | Tidak ada retensi berbasis waktu. Log permintaan pemindaian, pengiriman notifikasi, laporan, dokumen, usulan AI, catatan lisensi, percobaan verifikasi, dan direktori bundel v1 yang tidak aktif terus bertambah sampai proyek, target, atau kanalnya dihapus | `api/app/models.py`, `api/app/routers/projects.py`, `api/app/offline/service.py`, `docs/review-2026-11-12.md` §4 | Tentukan retensi per kelas data (RS-TSD §10, RS-AM §9) |
| OI-08 | Celah | `RS_SECRET_KEY` tidak dapat dirotasi tanpa kehilangan data: tidak ada alat enkripsi ulang dan tidak ada dukungan untuk kunci lama di samping kunci baru. Kredensial target, rahasia webhook, token pelacak, dan token instans Update Server menjadi tidak dapat dibaca (§5.4) | `api/app/crypto.py`, `api/app/target_auth.py`, `api/app/notify.py`, `api/app/trackers/service.py`, `api/app/offline/online.py` | Sediakan perintah enkripsi ulang, atau dokumentasikan prosedur pemasukan ulang di RS-AM §9.7 |
| OI-09 | Ketidaksesuaian | README "Repository layout" mencantumkan `compose.yaml` sebagai `web + api + db` dan `features/` sebagai `auth, users`; kode memiliki lima layanan dan 15 folder fitur. README "Build phases" masih menandai Phase 0 sebagai "(current)" | `README.md`, `compose.yaml`, `web/src/features/` | Perbarui README |
| OI-10 | Ketidaksesuaian | `docs/REVIEW.md` §3 menyatakan bahwa worker terpisah tidak memiliki heartbeat dan mencantumkan heartbeat serta pengambilalihan (takeover) sebagai "Not started". Kode memiliki heartbeat (`scan_executors`), reaper, dan penolakan ID ganda | `docs/REVIEW.md`, `api/app/scanning/monitor.py`, `api/app/worker.py` (`other_worker_problem`) | Tandai heartbeat sebagai sudah diselesaikan; pengambilalihan masih belum dibangun (`LIM-27`) |
| OI-11 | Ketidaksesuaian | §3 dokumen persyaratan ("RiftScope today", diperiksa pada commit `3005828`) tidak lagi menggambarkan build yang didokumentasikan: misalnya "Nothing is enforced while unlicensed", "Any validly signed bundle installs on any instance", "There is no rollback", "`RS_AIR_GAPPED` only informs the UI". Lampiran B.2-nya menunjukkan pencabutan katalog dengan kunci `name`; RiftScope membaca, dan Update Server menulis, `package` | `UpdateServer/docs/requirements/scan-definitions-and-updates.md` §3, Lampiran B.2, `UpdateServer/server/app/services/instances.py`; `api/app/entitlements.py`, `api/app/offline/packages.py`, `api/app/offline/updates.py` (`read_catalog`) | Tandai §3 sebagai historis dan perbaiki contoh di Lampiran B.2 |
| OI-12 | Ketidaksesuaian | `ScanStatus.QUEUED` diberi komentar "retained for back-compat" tetapi dispatcher memakainya secara aktif; `TargetStatus.RETIRED` didefinisikan tetapi tidak ada kode yang mengaturnya | `api/app/enums.py`, `api/app/scanning/dispatch.py` | Perbaiki komentarnya; implementasikan atau hapus `retired` |
| OI-13 | Pertanyaan | Kebijakan persetujuan bawaan adalah `second_approver = "off"`: orang yang merencanakan pemindaian boleh menyetujuinya. Persetujuan empat mata bersifat opt-in di konfigurasi pemindaian | `api/app/scanning/settings.py`, `api/app/routers/scans.py` (`approve_scan`) | Konfirmasi bahwa nilai bawaan ini memang disengaja dan catat keputusannya (§9) |
| OI-14 | Belum terverifikasi | Versi engine adalah konstanta `0.1.0` di `api/app/__init__.py` (juga di `pyproject.toml` dan `package.json`). Paket disaring dan ditolak berdasarkan nilai itu (`min_engine`, `max_engine`, `X-RiftScope-Engine`). Tidak ada aturan rilis yang menyatakan kapan nilainya berubah; paket dengan `min_engine` di atas `0.1.0` (contoh dalam persyaratan memakai `1.3.0`) ditolak dengan `engine` | `api/app/__init__.py`, `api/app/offline/package.py`, `api/app/offline/updates.py`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md` Lampiran B.1 | Tetapkan aturan penomoran versi engine untuk rilis dan periksa terhadap US-TSD §6.5 |
| OI-15 | Belum terverifikasi | Pernyataan tentang integrasi berikut hanya bersandar pada pembacaan kode dan tiruan (fake): Jira dan GitHub terhadap layanan sungguhan, TLS implisit SMTP (port 465), webhook obrolan sungguhan, penyedia AI, OIDC terhadap penyedia identitas sungguhan, dan dua worker yang berjalan bersamaan (`docs/REVIEW.md` §3, "Not exercised against the real thing") | `docs/REVIEW.md`, `api/app/trackers/jira.py`, `api/app/trackers/github.py`, `api/app/notify.py`, `api/app/ai/providers/`, `api/app/routers/oidc.py` | Jalankan uji penerimaan secara langsung (live) dan catat hasilnya di Lampiran D |
| OI-16 | Ketidaksesuaian | Di `deploy/docker-compose.offline.yml`, entri `environment:` untuk `RS_PUBLIC_URL`, `RS_CORS_ORIGINS`, `RS_COOKIE_SECURE`, `RS_DATABASE_URL`, `POSTGRES_PASSWORD` milik basis data, dan port yang dipublikasikan mengambil nilainya dari interpolasi Compose (shell, atau berkas `.env` di direktori proyek), dan `environment:` didahulukan daripada `env_file:`. Karena itu, nilai yang hanya diatur di `deploy/offline.env`, sebagaimana diinstruksikan README deploy §3, tidak dipakai untuk kunci-kunci ini, dan nilai bawaannya (`http://localhost:8080`, kata sandi `riftscope`, port 8080) yang berlaku | `deploy/docker-compose.offline.yml`, `deploy/offline.env.example`, `deploy/README.md` §3–§4, `docs/review-2026-11-12.md` §4 | Konfirmasi pada host yang berjalan; hapus kunci yang terduplikasi atau dokumentasikan `--env-file deploy/offline.env` |
| OI-17 | Pertanyaan | `GET /api/docs` dan `GET /api/openapi.json` disajikan tanpa autentikasi (nilai bawaan FastAPI), sehingga siapa pun yang menjangkau C-05 dapat membaca daftar rute lengkap | `api/app/main.py` (`create_app`) | Putuskan apakah keduanya dipertahankan, dilindungi, atau dinonaktifkan di produksi (§7) |
| OI-18 | Ketidaksesuaian | Unggahan yang dikirim dalam potongan disiapkan di direktori sementara kontainer (`<temp>/riftscope-uploads`), bukan di volume bersama. `api/app/staging.py` menyatakan bahwa "does not matter which worker of the API gets which piece", dan README deploy menyarankan menjalankan lebih banyak kontainer API di belakang `web`; dengan beberapa kontainer API, potongan-potongan dari satu unggahan dapat tiba di kontainer yang berbeda dan unggahan gagal | `api/app/staging.py` (`root`), `deploy/README.md` (Capacity of the API process), `deploy/nginx.conf` | Siapkan unggahan di volume konten bersama, atau dokumentasikan bahwa potongan memerlukan satu kontainer API; konfirmasi secara langsung |
| OI-19 | Celah | Arsip templat Nuclei yang diunggah administrator diekstrak tanpa batas ukuran hasil ekstraksi (hanya batas unggahan 300 MB yang berlaku), berbeda dengan bundel dan paket, yang ekstraksinya dibatasi oleh ukuran bertanda tangan | `api/app/scanning/nuclei.py` (`_extract`, `store_uploaded_archive_file`), `api/app/uploads.py` (`MAX_TEMPLATES_BYTES`) | Batasi ukuran hasil ekstraksi dan jumlah berkas (§7.4) |
| OI-20 | Terselesaikan | `docs/review-2026-11-12.md` (§2.6 dan tabel statusnya) melaporkan "Reactivating a user brings back their API tokens" sebagai sudah diperbaiki. Pada `814d332` kode tidak mencabut token saat penonaktifan: `update_user` hanya menaikkan `session_version`, dan `authenticate` menolak token hanya selama penggunanya tidak aktif, sehingga mengaktifkan kembali pengguna membuat setiap token yang belum kedaluwarsa dan belum dicabut berfungsi lagi (`LIM-19`); docstring modul `app.api_tokens` ("deactivating the user turns every token off") hanya berlaku selama pengguna tetap tidak aktif. Diselesaikan oleh `4a246de`, yang mencabut token pengguna yang masih berfungsi saat penonaktifan, dan `8dd5ece`, yang saat pengaktifan kembali mencabut setiap token yang masih dimiliki akun yang dinonaktifkan sebelum `4a246de`; setiap pencabutan diaudit sebagai `api_token.revoke` dengan `reason` | `docs/review-2026-11-12.md`, `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`authenticate`, `revoke_all`), `api/tests/test_api_tokens.py` (`test_invalid_revoked_expired_tokens_and_deactivated_users`, `test_disabling_a_user_revokes_their_tokens_and_enabling_them_does_not_bring_them_back`, `test_enabling_an_account_disabled_before_tokens_were_revoked_revokes_them_then`) | Tidak ada: pernyataan tinjauan kini sesuai dengan kode |
| OI-21 | Celah | Rantai hash audit berupa SHA-256 biasa tanpa kunci dan tanpa jangkar eksternal. Akun basis data yang menjalankan migrasi memiliki `audit_log` dan dapat menghapus trigger hanya-tambah (downgrade migrasi 0002 melakukan persis hal itu), lalu menulis ulang baris dan menghitung ulang setiap hash sesudahnya; `/api/audit/verify` akan melaporkan rantai yang bersih. Docstring `app.audit` menyatakan bahwa pengakalan semacam itu "would still" terdeteksi, yang hanya berlaku untuk pengubahan sebagian | `api/app/audit.py`, `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `api/Dockerfile` (perintah start) | Putuskan sebuah jangkar (ekspor berkala hash ujung, kunci HMAC di luar basis data, atau peran basis data runtime dengan hak minimum); perbaiki docstring-nya |
| OI-22 | Belum terverifikasi | Parameter hashing kata sandi adalah nilai bawaan pustaka `argon2-cffi` (`PasswordHasher()` tanpa argumen); RiftScope tidak menguncinya dan tidak melakukan hashing ulang bila nilainya berubah. Nilai di §7.2.1 berasal dari dokumentasi pustaka untuk versi terkunci 25.1.0, bukan dari kode repositori | `api/app/security.py`, `api/uv.lock` | Kunci parameternya di kode dan lakukan hashing ulang saat masuk bila `check_needs_rehash` mengharuskannya |
| OI-23 | Celah | Tidak ada pengujian otomatis yang mencakup header keamanan peramban dan API (CSP, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `Cache-Control: no-store`) atau atribut `SameSite=Lax` pada cookie sesi (`SEC-38`, `SEC-03`) | `deploy/nginx.conf`, `web/nginx.conf`, `api/app/main.py`, `api/app/sessions.py`, `api/tests/` | Tambahkan pengujian API untuk header middleware dan atribut cookie, serta pemeriksaan CI atas header nginx di job `compose` |
| OI-24 | Celah | Tidak ada pengujian otomatis yang membuktikan isolasi jaringan MobSF (jaringan internal `mobsf`) atau basis data (jaringan internal `data`); job CI `compose` hanya membuktikan bahwa worker dapat menjangkau MobSF (`SEC-39`) | `compose.yaml`, `deploy/docker-compose.offline.yml`, `.github/workflows/ci.yml` | Tambahkan langkah smoke yang menunjukkan bahwa MobSF tidak dapat membuka koneksi keluar |
| OI-25 | Celah | Redirect dan callback OIDC (PKCE `S256`, state, nonce) tidak memiliki pengujian otomatis; hanya `resolve_sso_user` yang diuji, dan `docs/REVIEW.md` §3 menyatakan bahwa OIDC belum dijalankan terhadap penyedia identitas (`SEC-06`) | `api/app/routers/oidc.py`, `api/tests/test_oidc.py`, `docs/REVIEW.md` | Tambahkan pengujian terhadap penyedia identitas tiruan (stub) |
| OI-26 | Celah | Verifikasi checksum saat build tidak memiliki pengujian; jadx dan apktool diunduh tanpa verifikasi checksum, dan MobSF ditarik sebagai `latest` (`SEC-40`, `LIM-16`). `docs/scanner-review-2026-11-13.md` §0 mencatat bahwa checksum yang dipublikasikan tidak dapat diambil | `api/Dockerfile`, `deploy/Dockerfile.api`, `compose.yaml`, `docs/scanner-review-2026-11-13.md` | Kunci checksum jadx dan apktool serta digest image MobSF |
| OI-27 | Celah | Constraint `CHECK` basis data yang mendukung gerbang otorisasi (`ck_target_ready_verified`, `ck_target_verified_evidence`, `ck_project_active_has_roe`, `ck_project_destructive_requires_roe`) tidak diuji secara langsung oleh pengujian mana pun; gerbang diuji pada tingkat API (`SEC-12`, `SEC-19`). Celah yang sama merupakan bagian dari OI-06 | `api/app/models.py`, `api/tests/` | Tambahkan pengujian yang langsung mencoba status terlarang dan mengharapkan galat integritas |
| OI-28 | Ketidaksesuaian | `deploy/README.md` (Network posture) menempatkan lalu lintas ke target di tempat "the engines run (the `worker`, or the `api` without one)". Di kode, uji ulang, uji login ke target, dan pemeriksaan kepemilikan berjalan di proses API bahkan ketika worker menjalankan pemindaian, sehingga kontainer API juga memerlukan izin ke target dan pengawasan lalu lintas keluar yang sama (`LIM-07`). Ketidaksesuaian yang sama dengan OI-03 | `deploy/README.md`, `api/app/routers/findings.py`, `api/app/routers/targets.py`, `api/app/scanning/target_rate.py` | Nyatakan di `deploy/README.md` dan RS-AM bahwa API juga mengirim lalu lintas ke target |
| OI-29 | Ketidaksesuaian | `docs/REVIEW.md` §3 ("Known limits") sebagian sudah usang: dokumen itu menyatakan bahwa worker terpisah tidak memiliki heartbeat (kode memiliki heartbeat di `scan_executors` dan reaper di `app.scanning.monitor`) dan bahwa `PATCH /findings/{id}` menerima client viewer sebagai penerima tugas (pengujian mewajibkan staf aktif dengan izin triase). Bagian heartbeat mengulang OI-10 | `docs/REVIEW.md`, `api/app/scanning/monitor.py`, `api/tests/test_access_control.py` (`test_assignees_are_active_staff_only`, `test_assignees_need_the_triage_permission`) | Perbarui `docs/REVIEW.md` |
| OI-30 | Ketidaksesuaian | `README.md` milik Update Server ("Not built yet") menyatakan bahwa RiftScope tidak memiliki agen pembaruan terjadwal dan "does not check by itself on a schedule", dan catatan status di persyaratan §12 mencantumkan "the online agent (7.3)" sebagai belum dibangun. RiftScope memiliki mode `off`, `manual`, dan `automatic`, dengan pemeriksaan setiap 6 jam secara bawaan dalam mode otomatis | `UpdateServer/README.md`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md` (§12), `api/app/offline/agent.py`, `api/tests/test_update_agent.py` | Perbarui kedua dokumen Update Server tersebut |
| OI-31 | Ketidaksesuaian | `deploy/README.md` §8 menggambarkan `key_id` sebuah kunci sebagai "SHA-256 of the public key"; kode memakai 16 karakter heksadesimal pertama dari SHA-256 atas pengodean PEM | `deploy/README.md`, `api/app/offline/signing.py` (`key_id`) | Perbaiki README |
| OI-32 | Ketidaksesuaian | `deploy/README.md` (Network posture) menyatakan "The `data` network is already `internal: true`". Hal itu berlaku untuk `deploy/docker-compose.offline.yml`; `compose.yaml` root tidak memiliki jaringan `data` dan menempatkan basis data di jaringan bawaan | `deploy/README.md`, `compose.yaml`, `deploy/docker-compose.offline.yml` | Sebutkan berkas compose mana yang dimaksud pernyataan tersebut |
| OI-33 | Pertanyaan | Unggahan dokumen diterima hanya berdasarkan `Content-Type` yang dideklarasikan; isinya tidak diperiksa, dan peta ekstensi di `ALLOWED_TYPES` tidak dipakai (`LIM-26`) | `api/app/documents.py` | Putuskan apakah magic bytes atau ekstensi perlu diperiksa |
| OI-34 | Pertanyaan | Dokumentasi API interaktif (`/api/docs`) dan skemanya (`/api/openapi.json`) disajikan tanpa proses masuk. Pertanyaan yang sama dengan OI-17 | `api/app/main.py` (`create_app`) | Putuskan apakah keduanya dinonaktifkan atau dilindungi di produksi |
| OI-35 | Belum terverifikasi | Angka uji beban di §8.1 diukur pada commit `1dfa8b2` (laporan §1–§6) dan, setelah perbaikan berikutnya, pada commit yang tidak disebutkan (laporan §8), bukan pada build yang didokumentasikan, `814d332` | `docs/load-test-2026-11-13.md` | Ulangi ramp pada build rilis dan catat commit-nya |
| OI-36 | Ketidaksesuaian | `README.md` (Checks) merangkum CI sebagai perintah-perintah yang tercantum "plus a Docker Compose smoke test"; `ci.yml` juga menjalankan `ruff format --check`, round-trip migrasi, dan job `airgapped-image`. README juga menyatakan bahwa CI berjalan "on every push"; `ci.yml` berjalan pada push ke `main`, pada pull request, dan secara manual | `README.md`, `.github/workflows/ci.yml` | Perbarui ringkasan di README |
| OI-37 | Celah | Panjang minimum 12 karakter untuk kata sandi pengguna yang dibuat dan kata sandi yang diganti hanya ditegakkan melalui validasi skema; tidak ada pengujian yang mengujinya (pemeriksaan untuk administrator hasil seeding diuji) (`SEC-01`) | `api/app/schemas.py` (`UserCreateIn`, `PasswordChangeIn`), `api/tests/test_auth.py` | Tambahkan pengujian untuk kata sandi yang terlalu pendek pada kedua rute |
| OI-38 | Ketidaksesuaian | Catatan status §12 dokumen persyaratan (2026-11-12) mencantumkan agen daring (§7.3) dan penyegaran lisensi sebagai belum dibangun. Pada commit `814d332` agen tersebut sudah ada, dengan mode `off`, `manual`, dan `automatic`, pemeriksaan terjadwal dengan back-off, penyegaran lisensi, dan laporan status. Ketidaksesuaian yang sama merupakan bagian dari OI-30. | `UpdateServer/docs/requirements/scan-definitions-and-updates.md` §12; `api/app/offline/agent.py`; `api/app/offline/updates.py` | Perbarui catatan status di dokumen persyaratan. |
| OI-39 | Ketidaksesuaian | DEF-09 menyatakan bahwa tingkat keparahan CVE yang tidak dikenal dianggap high, "as today". Kode menilai entri semacam itu berdasarkan pita CVSS-nya, atau Medium bila tidak ada, dan sebuah pengujian memastikan bahwa nilainya bukan High. | `api/app/scanning/cve_feed.py` (`_severity`); `api/tests/test_cve_feed.py::test_a_severity_nobody_stated_is_not_high` | Pemilik produk memutuskan; lalu selaraskan DEF-09 atau kodenya. |
| OI-40 | Ketidaksesuaian | FND-02 menyatakan bahwa judul dan deskripsi tetap seperti saat pertama kali dilaporkan. Saat terdeteksi ulang, runner mengganti deskripsi dengan deskripsi engine saat ini; judulnya tetap. | `api/app/scanning/runner.py` (`_refresh`); `api/tests/test_review_store.py::test_a_description_that_names_what_was_seen_follows_the_evidence` | Pemilik produk memutuskan; lalu selaraskan FND-02 atau kodenya. |
| OI-41 | Ketidaksesuaian | LIC-02 menyebut kode penolakan `expired`, `cap`, dan `module`, sedangkan LIC-06 dan AC-13 mengharapkan `entitlement` untuk impor pada instalasi tanpa lisensi. Kode memakai `feature`, `limit`, dan `entitlement`, dan instalasi tanpa lisensi (Community) ditolak untuk impor atau pemeriksaan dengan kode HTTP 403 `feature` (`content.updates`). | `api/app/entitlements.py` (`require_feature`, `assert_limit`); `api/app/offline/service.py` (`LicenseBlock`); `docs/licensing.md` §5; `api/tests/test_entitlements.py::test_bundles_need_updates_and_freeze_at_the_update_end` | Perbarui LIC-02, LIC-06, dan AC-13 sesuai kontrak edisi di `docs/licensing.md`. |
| OI-42 | Ketidaksesuaian | PKG-08 menyatakan bahwa kind bundel v1 dipetakan ke paket `cve-db`, `nuclei-templates`, dan `taxonomy`. Kode menyimpan bundel v1 di `offline_bundles` dan memakai mana yang bertanggal lebih akhir di antara konten v1 dan paket; konten v1 `cwe_owasp` tidak memiliki pembaca. | `api/app/scanning/cve_feed.py` (`active_path`); `api/app/scanning/nuclei.py` (`vendor_templates`); `api/app/offline/bundle.py` (`KINDS`) | Perbarui PKG-08 dan MIG-05, atau rencanakan pemetaannya sebagai pekerjaan di §10. |
| OI-43 | Ketidaksesuaian | UPD-05 menyatakan bahwa worker hanya membaca penyimpanan definisi. Dengan `RS_SCAN_WORKER=external`, proses apa pun yang menjalankan pemindaian, termasuk worker, dapat mengklaim dan menjalankan pemeriksaan otomatis; satu pemeriksaan pada satu waktu tetap ditegakkan. | `api/app/offline/agent.py` (docstring modul, `claim`); `api/app/scanning/dispatch.py` (`ExecutorLoop.tick_updates`) | Putuskan apakah persyaratan atau desainnya yang berubah, dan nyatakan pilihannya di §4.8. |
| OI-44 | Belum terverifikasi | UPD-02 dan NFR-01: TLS 1.2, proxy HTTPS, dan bundel CA khusus berasal dari nilai bawaan httpx 0.28.1 (`HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`) dan Python (3.12 di `api/Dockerfile`, 3.13 di `deploy/Dockerfile.api`), bukan dari pengaturan RiftScope. Tidak ada pengujian yang mengujinya, dan berkas compose tidak meneruskan variabel-variabel ini. | `api/app/offline/online.py` (`_client`); `api/uv.lock`; `api/Dockerfile`; `deploy/Dockerfile.api`; `compose.yaml` | Uji pemeriksaan melalui proxy dan terhadap CA privat; dokumentasikan variabelnya di RS-AM §5. |
| OI-45 | Ketidaksesuaian | UPD-07 mencantumkan kanal di antara field yang dibawa permintaan dan tidak mengizinkan hal lain. RiftScope tidak mengirim kanal (server yang memutuskan), dan laporan statusnya menambahkan `mode` (apakah pemeriksaan itu otomatis). `definition_set_id` tercantum di Lampiran D persyaratan. | `api/app/offline/updates.py` (`report`, `check`) | Tambahkan `mode` ke UPD-07, atau berhenti mengirimkannya; konfirmasi bahwa pemilihan kanal dilakukan di sisi server. |
| OI-46 | Ketidaksesuaian | AUD-01 dan AC-07 menyebut `definitions.activate`, `definitions.rollback` (alasan "revoked by vendor"), dan `license.refresh`. Kode mencatat `definitions.install` (pemasangan dan aktivasi adalah satu langkah), `definitions.revoked` beserta alasan dari vendor dan versi yang kini dipakai, `license.install` dengan `via: update_check`, dan satu entri `definitions.check` per pemeriksaan. | `api/app/offline/agent.py` (`audit_results`, `_audit_check`) | Selaraskan nama aksi di persyaratan atau di kode sebelum auditor menyusun query berdasarkan nama-nama tersebut. |
| OI-47 | Pertanyaan | Lisensi perpetual tanpa `updates.until` tidak memiliki tanggal akhir pembaruan di RiftScope, sehingga setiap rilis berikutnya terpasang. `docs/licensing.md` §7 menyatakan bahwa penerbit mewajibkan `updates.until` untuk masa berlaku perpetual, tetapi RiftScope tidak menegakkannya. | `api/app/entitlements.py` (`from_license`); `docs/licensing.md` §4, §7 | Pemilik memutuskan apakah RiftScope harus menolak pembaruan konten di bawah lisensi semacam itu, atau memperlakukan tanggal yang tidak ada sebagai tidak berhak. |
| OI-48 | Celah | Berdasarkan pembacaan kode (tidak dijalankan), uji ulang atas temuan header keamanan yang aturannya dinonaktifkan, atau dihapus oleh pembaruan vendor, hanya memakai aturan yang berlaku, tidak melihat header itu dilaporkan, dan menutup temuan sebagai terverifikasi telah diperbaiki. FND-04 mensyaratkan agar temuan semacam itu tidak ditandai telah diperbaiki, dengan uji ulang yang menyatakan alasannya. Path daftar probe yang dihapus sudah ditangani (`_narrowed`). | `api/app/scanning/retest.py` (`retest_finding`, `_is_the_finding`, `_finish`); `api/app/scanning/header_rules.py` (`load`) | Jadikan uji ulang semacam itu tidak meyakinkan (inconclusive) beserta alasannya, dan tambahkan pengujian. |
| OI-49 | Pertanyaan | Lampiran D dan SRV-13 dalam persyaratan menetapkan agar unduhan paket menjawab `302` ke URL CDN berumur pendek. Klien RiftScope tidak mengikuti redirect dan menolak jawaban apa pun selain `200`. Update Server pada build yang didokumentasikannya menyajikan berkas secara langsung, sehingga saat ini tidak ada yang gagal; peralihan ke redirect CDN akan merusak unduhan RiftScope. | `UpdateServer/docs/requirements/scan-definitions-and-updates.md` Lampiran D; `api/app/offline/online.py` (`_client`); `api/app/offline/updates.py` (`_download`); `UpdateServer/server/app/routers/v1.py` (`download`) | Putuskan sebelum ada perubahan CDN; catat aturannya di §6.4 dan di US-TSD §6. |
| OI-50 | Ketidaksesuaian | Lampiran B.2 persyaratan menunjukkan pencabutan katalog sebagai `{"name", "sequence", "reason"}`. RiftScope membaca `package`, yang juga dikirimkan oleh Update Server. Ketidaksesuaian yang sama merupakan bagian dari OI-11. | `UpdateServer/docs/requirements/scan-definitions-and-updates.md` Lampiran B.2; `api/app/offline/updates.py` (`read_catalog`); `UpdateServer/server/app/services/instances.py` (`_revocations`) | Perbaiki Lampiran B.2 dokumen persyaratan. |
| OI-51 | Belum terverifikasi | Sebagian perilaku yang ditandai Diimplementasikan bersandar pada pembacaan kode, tanpa pengujian untuk kasus persisnya: rilis yang diaktifkan selama pemindaian berjalan (ACT-03, NFR-02), jam yang dimundurkan selama impor paket (AC-04), fallback `expires_at` untuk lisensi v1 (LIC-05), pembaruan lisensi yang diikuti rilis yang sebelumnya ditolak (AC-05), dan temuan CVE banner di sepanjang perubahan CWE (AC-15). | `api/tests/test_definitions.py`; `api/tests/test_update_agent.py`; `api/tests/test_online_updates.py`; `api/tests/test_entitlements.py`; `api/tests/test_review_store.py` | Tambahkan pengujian yang terarah, lalu perbarui matriks ini. |
| OI-52 | Ketidaksesuaian | `docs/load-test-2026-11-13.md` §5 menyatakan bahwa pengujian berjalan dengan Python 3.13 dan bahwa "the images use 3.12". `deploy/Dockerfile.api`, image untuk penerapan luring dan Coolify, memakai `python:3.13-slim`, sebagaimana sudah terjadi pada commit yang diuji, `1dfa8b2`; hanya `api/Dockerfile` yang memakai 3.12. §8.1.3 menyebutkan keduanya | `docs/load-test-2026-11-13.md`; `api/Dockerfile`; `deploy/Dockerfile.api` | Perbaiki kalimat tersebut di laporan. |
| OI-53 | Ketidaksesuaian | `docs/review-2026-11-12.md` §2 ("Solid") menyatakan bahwa `HumanOnly` mencakup "all 15 approval routes". Pada commit `814d332`, `require_human` menjaga 19 rute, dan `api/tests/test_api_tokens.py` (`HUMAN_ONLY`) mengunci tepat 19 rute tersebut (§7.3.4). | `docs/review-2026-11-12.md`; `api/app/deps.py` (`require_human`); `api/tests/test_api_tokens.py` (`HUMAN_ONLY`) | Perbarui tinjauan tersebut, atau tetapkan pengujian itu sebagai otoritas daftarnya. |
| OI-54 | Kesenjangan | Batas impor paket AI hanya berlaku untuk impor langsung. Tidak ada modul di `api/app/ai/` yang mengimpor `app.scanning.transport`, `app.scanning.egress_proxy`, atau `app.scanning.engines`, tetapi agen planner mengimpor `app.scanning.planner`, yang mengambil konstanta dari `app.scanning.transport` dan mengimpor `checks`, `crawl`, `tls_check`, dan `destructive`, yang juga mengimpor transport tersebut. Tidak ada kode pengirim lalu lintas yang dipanggil (§2.3.2), tetapi uji batas impor seperti yang diusulkan di OI-06 akan gagal kecuali dibatasi pada impor langsung | `api/app/ai/agents/planner.py`, `api/app/scanning/planner.py`, `api/app/scanning/transport.py` | Pindahkan konstanta bersama keluar dari `app.scanning.transport` lalu uji seluruh graf impor, atau catat bahwa batas tersebut hanya mencakup impor langsung |
| OI-55 | Kesenjangan | `compose.yaml` di root tidak meneruskan pengaturan `RS_AI_*` apa pun ke `api` atau `worker`, dan `deploy/docker-compose.coolify.yml` hanya meneruskan `RS_AI_ENABLED` dan `RS_AI_MODE` (bukan `RS_AI_BASE_URL`, `RS_AI_API_KEY`, atau `RS_AI_MODEL`). Compose membaca `.env` hanya untuk mengisi berkas compose, dan `api/.dockerignore` mengecualikan `.env` dari image, sehingga nilai yang hanya ditetapkan di `.env` tidak pernah sampai ke kontainer dan lapisan AI tetap menggunakan proposer bawaan. Dengan worker terpisah, worker menjalankan tahap tinjauan APK dan memerlukan nilai yang sama dengan API. `deploy/README.md` ("Deploy on Coolify") menyatakan bahwa menetapkan `RS_AI_MODE` bersama `RS_AI_BASE_URL` atau `RS_AI_API_KEY` sudah cukup. Hanya berkas luring yang meneruskannya, melalui `env_file` | `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/.dockerignore`, `deploy/README.md`, `api/app/config.py` | Teruskan pengaturan `RS_AI_*` ke `api` dan `worker` di kedua berkas compose, atau dokumentasikan perubahan tersebut di RS-AM; pastikan perilaku Coolify pada penerapan yang berjalan |
| OI-56 | Pertanyaan | Docstring modul `app.verification` menyatakan bahwa berkas well-known harus sama dengan token (`== token`). `check_well_known` menerima setiap jawaban `200` yang body-nya, setelah dipotong menjadi 4.096 karakter, memuat token tersebut; pemeriksaan DNS juga menerima record TXT yang memuatnya | `api/app/verification.py` (`check_well_known`, `check_dns_txt`) | Pemilik keamanan memutuskan apakah pencocokan berdasarkan kandungan (containment) memang disengaja; selaraskan docstring atau pemeriksaannya |
| OI-57 | Ketidaksesuaian | Docstring modul `app.offline.packages` mencantumkan pemeriksaan penolakan dengan `schema` setelah `entitlement` dan `downgrade`. `_install_one` memeriksa `schema` tepat setelah `engine`, sebelum `entitlement` dan `downgrade`; §4.8 dan IF-43 mengikuti kode | `api/app/offline/packages.py` (`_install_one`) | Perbaiki docstring |
| OI-58 | Kesenjangan | `deploy/Dockerfile.api` membangun dari root repositori dan menyalin `api/` secara utuh, setelah membuat virtual environment. Repositori tidak memiliki `.dockerignore` di root (hanya `api/.dockerignore`, yang berlaku bila `api/` menjadi konteks build, seperti pada `compose.yaml`). Akibatnya, `api/.env` lokal (berkas yang dijelaskan `api/.env.example` untuk pengembangan lokal), `api/.venv`, dan `api/tests` ikut tersalin ke image deploy: `.venv` lokal digabungkan di atas virtual environment image, dan pemuat pengaturan membaca `/app/.env` untuk setiap nilai `RS_*` yang tidak ditetapkan oleh lingkungan | `deploy/Dockerfile.api`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `api/.dockerignore`, `api/.env.example`, `api/app/config.py` (`Settings`) | Tambahkan `.dockerignore` untuk konteks build root repositori yang mengecualikan `.env`, `.venv`, dan `tests`; bangun image rilis dari checkout yang bersih |
| OI-59 | Pertanyaan | Kill switch tidak menghentikan pemeriksaan kepemilikan well-known. `_run_check` (`POST /api/targets/{id}/verify/well-known`) tidak memeriksa kill switch maupun gerbang (target belum terverifikasi) dan hanya menerapkan kategori alamat dari `verification.address_allowed`, bukan jendela otorisasi atau ruang lingkup port. Kill switch dimaksudkan untuk menghentikan semua pemindaian (`engage_kill_switch`), dan uji ulang serta uji login ditolak selama kill switch aktif | `api/app/routers/targets.py` (`_run_check`, `verify_well_known`), `api/app/verification.py` (`HttpxFetcher`, `address_allowed`), `api/app/routers/system.py` (`engage_kill_switch`) | Pemilik memutuskan apakah pemeriksaan kepemilikan ditolak selama kill switch aktif; catat keputusannya |

**Sumber:** sebagaimana tercantum per baris

## Lampiran D. Catatan verifikasi

### D.1 Verifikasi manual yang dilakukan

| Tanggal | Metode | Cakupan | Hasil |
|---|---|---|---|
| 2026-11-15 | Pemeriksaan manual (desk check) atas setiap pernyataan terhadap sumbernya pada commit `814d332` (kode terlebih dahulu; README, tinjauan, dan laporan uji beban sesudahnya) | §7, §8, §9, §10, Lampiran B dan C | Selesai; pengecualian dicantumkan di Lampiran C |
| 2026-11-15 | Pemeriksaan dengan skrip bahwa setiap fungsi pengujian yang dikutip ada dengan nama tersebut (`file::function`, 220 rujukan) | Kolom Pengujian di §7.8 | Selesai; semuanya ditemukan |
| 2026-11-15 | Perbandingan dengan skrip antara aksi audit di §7.6.1 dan literal aksi di `api/app/` (panggilan `audit.record` yang literal, kondisional, dan berbasis dictionary) | §7.6.1 | Selesai; tidak ada aksi di kode yang tidak tercantum di tabel |
| 2026-11-15 | Label UI bercetak tebal dibandingkan dengan `web/src` (`lib/nav.ts`, `features/licensing/ActivationPanel.tsx`, `features/system/OfflinePage.tsx`) | §7–§10, Lampiran B | Selesai |
| 2026-11-15 | Pemeriksaan keberadaan setiap path yang disebut di baris `**Sumber:**` | §7–§10, Lampiran B–D | Selesai |
| 2026-11-15 | Tinjauan perubahan (delta) untuk commit `4a246de` (menonaktifkan akun mencabut token API-nya) dan `8dd5ece` (mengaktifkan akun mencabut token yang masih dimilikinya dari sebelumnya): `git diff 814d332 8dd5ece -- api web deploy` dibaca (diff tersebut mengubah `api/app/api_tokens.py`, `api/app/routers/users.py`, `api/tests/test_api_tokens.py`, dan `web/src/features/users/UsersPage.tsx`, dan tidak mengubah berkas lain di bawah `api`, `web`, atau `deploy`); setiap bagian tentang penonaktifan, pengaktifan kembali, dan token API diperiksa terhadap `update_user`, `revoke_all`, `authenticate`, serta pengujian `test_disabling_a_user_revokes_their_tokens_and_enabling_them_does_not_bring_them_back` dan `test_enabling_an_account_disabled_before_tokens_were_revoked_revokes_them_then`; nama pengujian di §7.8 diperiksa lagi dengan skrip (222 rujukan) dan titik pemanggilan `audit.record` dihitung ulang (122); `python3 tools/docs/check_docs.py --doc TSD` dijalankan | Lembar kendali, §1.4, §4.1, §7.1.4, §7.2.5, §7.6.1, §7.8 (SEC-10), §10 (LIM-19), Lampiran C (OI-20), Lampiran A diperiksa (tidak ada baris tentang token API) | Selesai; build yang didokumentasikan dipindahkan ke `8dd5ece`; LIM-19 dan OI-20 terselesaikan; setiap pemeriksaan lulus, tanpa peringatan; tidak ada butir terbuka yang ditambahkan |

**Sumber:** `api/tests/`, `api/app/` (lokasi pemanggilan `audit.record`), `web/src/lib/nav.ts`, `web/src/features/licensing/ActivationPanel.tsx`, `web/src/features/system/OfflinePage.tsx`

### D.2 Kriteria penerimaan untuk dokumen ini

| ID | Kriteria | Metode | Status | Bukti |
|---|---|---|---|---|
| AC-TSD-01 | Setiap layanan compose muncul di §3.1 | Bandingkan layanan dalam `compose.yaml`, `deploy/docker-compose.offline.yml`, dan `deploy/docker-compose.coolify.yml` dengan §3.1 | Lulus | Tinjauan independen, 2026-11-15: sebuah skrip membaca layanan dari ketiga berkas tersebut (root: `db`, `api`, `worker`, `mobsf`, `web`; luring dan Coolify: `db`, `api`, `web`) dan menemukan masing-masing di tabel §3.1 sebagai `C-01` sampai `C-05`; blok `mobsf` yang dijadikan komentar di berkas Coolify adalah `C-04`. Periksa ulang bila §3.1 berubah |
| AC-TSD-02 | Setiap invarian dipetakan ke mekanisme, kode, dan pengujian (§2.3) | Telusuri setiap invarian di §2.3 ke baris `SEC-NN` | Lulus | Tinjauan independen, 2026-11-15: masing-masing dari keempat invarian di §2.3 memiliki mekanisme beserta kode dan pengujiannya; sebuah skrip menemukan ke-73 rujukan pengujian di §2.3 (72 pengujian yang berbeda) dalam `api/tests/` serta setiap nama kode di samping path-nya. Satu mekanisme, yaitu batas impor AI, tidak memiliki pengujian (OI-06). §7.8.1 memetakan setiap invarian ke kontrol `SEC-NN`, masing-masing dengan kode dan pengujian |
| AC-TSD-03 | Setiap kontrol di §7.8 menyebut kode dan pengujian, atau ditandai | Pemeriksaan manual atas register; pemeriksaan nama pengujian dengan skrip | Lulus | 40 kontrol; 38 menyebut pengujian otomatis (untuk `SEC-40` hanya job CI); `SEC-38` dan `SEC-39` ditandai "Tidak ada pengujian otomatis" dan dicatat sebagai `OI-23` dan `OI-24`; celah pengujian parsial dicatat sebagai `OI-20`, `OI-25`, `OI-26`, `OI-27`, `OI-37` |
| AC-TSD-04 | Setiap ID persyaratan dipetakan di Lampiran A | Bandingkan ID persyaratan dengan Lampiran A | Lulus | Tinjauan independen, 2026-11-15: sebuah skrip yang dibangun di atas `tools/docs/check_docs.py` mengambil 100 ID dari dokumen persyaratan (76 di §7, NFR-01 sampai NFR-08, AC-01 sampai AC-16) dan menemukan satu baris untuk masing-masing di Lampiran A, dalam bahasa Inggris maupun bahasa Indonesia; prioritasnya cocok (A.6.2) |
| AC-TSD-05 | Seorang engineer senior yang baru bergabung dapat menelusuri sebuah pemindaian dari Start hingga temuan tersimpan hanya dengan TSD | Penelusuran (walkthrough) oleh peninjau yang belum membaca kode | Tertunda | Memerlukan peninjau |
| AC-TSD-06 | Seorang peninjau keamanan dapat menyusun model ancaman dari TSD tanpa membaca kode | Latihan pemodelan ancaman secara independen yang hanya memakai §2, §3, §4, dan §7 | Tertunda | Memerlukan peninjau; §7.1 menyediakan aset, aktor, batas, dan tabel STRIDE |
| AC-TSD-07 | Diagram sesuai dengan berkas compose dan kode | Pemeriksaan manual atas setiap diagram terhadap `compose.yaml`, `deploy/docker-compose.offline.yml`, dan kode | Lulus | Tinjauan independen, 2026-11-15: ke-20 diagram (19 di §2–§5, satu di §7.1.3) diperiksa terhadap berkas compose dan kode: layanan, jaringan, port, dan volume; rute dan redirect; status pemindaian; nama tabel; serta alur OIDC, pemindaian, APK, bundel, pemeriksaan pembaruan, aktivasi, dan notifikasi. Tidak ditemukan ketidaksesuaian |

**Sumber:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `.github/workflows/ci.yml`, `api/tests/`, `api/app/`, `tools/docs/check_docs.py`, `UpdateServer/docs/requirements/scan-definitions-and-updates.md`

### D.3 Tinjauan independen

| Tanggal | Peninjau | Cakupan | Hasil |
|---|---|---|---|
| 2026-11-15 | Tinjauan independen berbantuan AI (Claude Code) | Bagian A (lembar kendali, §1–§6): sekitar 575 klaim, sekitar 338 di antaranya baris tabel referensi dan sekitar 237 klaim naratif; ke-339 path yang dikutip dapat ditemukan | 26 dikoreksi; 6 butir terbuka ditambahkan (OI-54 sampai OI-59) |
| 2026-11-15 | Tinjauan independen berbantuan AI (Claude Code) | Hanya bagian B (§7–§10, Lampiran A–D), terhadap commit `814d332`: 40 kontrol di §7.8 beserta mekanisme, kode, dan 220 nama pengujiannya; 52 dari 104 baris Lampiran A secara manual, serta ke-100 ID persyaratan, 76 prioritas, dan 105 rujukan pengujian dengan skrip; §7.2–§7.7, angka-angka §8 terhadap laporan uji beban dan `ci.yml`, ke-13 keputusan, LIM-01 sampai LIM-36, 30 entri glosarium, dan 30 butir terbuka; setiap path dan nama kode yang dikutip dengan skrip. OI-52 yang lama (tidak ada `LIM-NN` di Lampiran A) telah diselesaikan dan nomornya dipakai ulang: kolom Rujukan desain kini menyebut `LIM-NN`-nya, dan LIM-37 sampai LIM-42 ditambahkan untuk persyaratan Belum diimplementasikan yang belum tercantum di §10 | 340 klaim diperiksa, 21 dikoreksi, 2 butir terbuka ditambahkan |
