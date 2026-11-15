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
| README penerapan | RiftScope on-prem and air-gapped deployment | [`deploy/README.md`](../../deploy/README.md) | Jalur penerapan (deployment), kepercayaan kunci, bundel, worker, dan postur jaringan |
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
| Lisensi dan definisi | Berkas dan kunci lisensi bertanda tangan Ed25519 yang diverifikasi secara luring; bundel dan paket definisi yang diimpor dari berkas atau, atas permintaan, dari Update Server vendor | `api/app/entitlements.py`, `api/app/offline/` |
| Notifikasi dan pelacak isu | Kanal webhook dan email; sinkronisasi Jira dan GitHub Issues | `api/app/notify.py`, `api/app/trackers/` |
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
| Satu proses API menerima paling banyak `RS_MAX_CONCURRENT_REQUESTS` (bawaan 16, paling banyak 32) permintaan sekaligus, dan nilainya harus lebih kecil daripada pool koneksi | Jika tidak, API menolak untuk start; permintaan yang berlebih mendapat `503` setelah `RS_REQUEST_QUEUE_SECONDS` | `api/app/admission.py`, `api/app/config.py` (`capacity_problem`) |
| Reverse proxy menunggu API paling lama 300 detik | Operasi panjang dijaga agar tetap di bawah batas itu: satu analisis APK (paling lama 280 detik), satu usulan AI (240 detik), satu pemeriksaan pembaruan manual (anggaran unduh 240 detik) | `deploy/nginx.conf`, `api/app/config.py`, `api/app/offline/updates.py` (`DOWNLOAD_BUDGET_SECONDS`) |

**Asumsi** (RiftScope bergantung padanya tetapi tidak menegakkannya):

- Reverse proxy (C-05) berada di depan API dan menimpa `X-Real-IP`. Catatan audit mengambil alamat klien dari header tersebut (`api/app/deps.py`, `client_ip`).
- TLS diterminasi di depan C-05 dan `RS_PUBLIC_URL` adalah alamat `https://` di produksi, sehingga cookie sesi membawa atribut `Secure` (`api/app/config.py`).
- Jam host tidak berjalan jauh lebih cepat. Jam yang dimundurkan tidak dapat menghidupkan kembali lisensi yang kedaluwarsa (§4.9), tetapi jam yang tidak sengaja dimajukan tetap mengikat sampai tanggal high-water yang tersimpan dihapus dari basis data.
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
| C-02 | `api` | REST API: proses masuk, gerbang otorisasi, perencanaan dan persetujuan, unggahan, laporan, lisensi, dan definisi. Saat start, layanan ini menerapkan migrasi dan membuat administrator pertama. Layanan ini menjalankan pengirim notifikasi dan sweep berkala. Dengan `RS_SCAN_WORKER: external`, layanan ini hanya mengantrekan pemindaian | Dibangun dari `./api` (`api/Dockerfile`): `python:3.12-slim` dengan Node 22, Chromium, Playwright 1.49.1, serta Nuclei, jadx, apktool, ZAP, dan JRE secara best-effort. Berjalan sebagai uid 10001 (`riftscope`). Perintah `alembic upgrade head && python -m app.seed && uvicorn app.main:app --host 0.0.0.0 --port 8000`. Bergantung pada `db` yang sehat (healthy) | 8000, diekspos ke jaringan compose, tidak dipublikasikan | `default`, `mobsf` | `content-data` di `/data/offline` |
| C-03 | `worker` | Eksekutor pemindaian: mengklaim pemindaian yang mengantre dan menjalankannya, memicu jadwal yang sudah jatuh tempo, menjalankan pekerjaan analisis mendalam APK, dan melakukan pemeriksaan definisi otomatis bila administrator telah mengaktifkannya | Build yang sama dengan C-02, perintah `python -m app.worker`. `restart: unless-stopped`, `stop_grace_period: 30s`. Bergantung pada `db` yang sehat dan `api` yang sudah start. `RS_SCAN_WORKER_ID` bernilai bawaan `worker` | Tidak ada | `default`, `mobsf` | `content-data` di `/data/offline` |
| C-04 | `mobsf` | Mobile Security Framework, dipanggil melalui REST API-nya untuk tahap MobSF dalam analisis mendalam APK | `opensecurity/mobile-security-framework-mobsf:latest` (versinya tidak dipatok, OI-05). `MOBSF_API_KEY` dari `RS_MOBSF_API_KEY`, `MOBSF_DOMAIN_MALWARE_SCAN: "0"`, `restart: unless-stopped` | 8000, hanya diekspos di `mobsf` | `mobsf` | Tidak ada |
| C-05 | `web` | nginx: menyajikan aplikasi satu halaman (single-page application) yang telah dibangun dan meneruskan `/api/` ke `api:8000` sebagai reverse proxy, dengan batas body per rute dan header keamanan | Dibangun dari `./web` (`web/Dockerfile`): tahap build `node:22-alpine` dengan pnpm 10.28.0, runtime `nginx:1.27-alpine` dengan `web/nginx.conf`. `SERVICE_FQDN_WEB_80: "/"` memungkinkan Coolify memberinya domain. Bergantung pada `api` | 80, diekspos, tidak dipublikasikan. Override memublikasikan `8080:80` | `default` | Tidak ada |

Jaringan dan volume yang dideklarasikan dalam `compose.yaml`:

- `default`: jaringan bawaan proyek (tidak dideklarasikan secara eksplisit). C-01, C-02, C-03, dan C-05 berada di jaringan ini. Jaringan ini adalah jalur ke target pemindaian.
- `mobsf`: `internal: true`, sehingga tidak memiliki jalur keluar dari host. Hanya C-02, C-03, dan C-04 yang berada di jaringan ini. MobSF tidak berada di belakang proxy ruang lingkup dan, jika dibiarkan, menghubungi host yang disebut oleh suatu aplikasi; jaringan inilah yang mencegahnya.
- `db-data`: berkas basis data.
- `content-data`: templat Nuclei yang diunggah, bundel dan paket definisi yang diimpor, serta APK yang menunggu analisis mendalam (§5.5). C-02 menulisnya dan C-03 membacanya.

C-02 dan C-03 sama-sama memerlukan `RS_SECRET_KEY` yang sama (C-03 mendekripsi kredensial target yang tersimpan, §5.4), basis data yang sama, dan volume konten. Keduanya tidak berbagi memori: antrean, permintaan penghentian, dan kill switch (penghenti darurat) disampaikan melalui basis data (§4.3).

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
| C-06 | Lapisan HTTP API | Pabrik aplikasi (application factory), penjaga saat start, rantai middleware (batas body, admission, CORS, cookie status OIDC, header CSRF, dan header keamanan), pendaftaran router di bawah `/api`, pemetaan galat (penolakan lisensi ke `403`, nilai yang tidak dapat disimpan ke `422`) | `main.py`, `body_limit.py`, `admission.py`, `routers/__init__.py`, `routers/health.py` | C-02 |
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
| C-17 | Lisensi dan hak penggunaan | Kunci vendor tepercaya, verifikasi dan pemasangan lisensi, kunci lisensi dan permintaan aktivasi, aktivasi daring, fitur dan batas edisi | `entitlements.py`, `offline/trust.py`, `offline/signing.py`, `offline/license.py`, `offline/licensekey.py`, `offline/service.py`, `offline/online.py`, `routers/offline.py` | C-02 |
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

**Kedua image API berbeda** (OI-04). `api/Dockerfile` berjalan sebagai `USER riftscope` (uid 10001) dan menjalankan uvicorn tanpa `exec`. `deploy/Dockerfile.api` menambahkan `postgresql-client`, menetapkan `RS_ENV=production`, `RS_AIR_GAPPED=true`, dan `UV_OFFLINE=1` di dalam image, start melalui `deploy/api-entrypoint.sh` (yang menyerahkan `/data/offline` kepada pengguna layanan lalu melepaskan hak root dengan `setpriv`), dan menjalankan uvicorn dengan `exec` sehingga uvicorn menerima sinyal penghentian. Hanya build `api/Dockerfile` yang memberlakukan `api/.dockerignore`; `deploy/Dockerfile.api` menyalin `api/` dari root repositori (OI-RA-05). Kedua image memasang Node 22, Chromium dari arsip Debian, Playwright 1.49.1, Nuclei 3.11.1 dan ZAP 2.17.0 (masing-masing diperiksa terhadap SHA-256 yang dipublikasikan), jadx 1.5.1 dan apktool 2.11.1 (tanpa checksum), semuanya secara best-effort.

**Urutan start-up.**

1. C-01 start; C-02 menunggu pemeriksaan kesehatannya (`depends_on: condition: service_healthy`).
2. C-02 menjalankan `alembic upgrade head`, lalu `python -m app.seed` (membuat administrator pertama jika belum ada), lalu uvicorn (§5.3).
3. `create_app` menolak untuk start bila `RS_SECRET_KEY` tidak dapat digunakan, bila konfigurasi kunci vendor ditolak, bila `RS_UPDATE_SERVER_URL` bukan `https://` di luar lingkungan pengembangan, atau bila batas permintaan tidak sesuai dengan pool koneksi (§4.1, §4.9).
4. Hook start-up menyinkronkan kill switch dari basis data, mengisi pustaka remediasi, mencatat baseline riwayat konfigurasi pemindaian, dan, hanya bila C-02 yang mengeksekusi pemindaian, menutup pemindaian dan pekerjaan APK yang ditinggalkan oleh eksekusi terakhirnya serta memulai loop eksekutor. Pengirim notifikasi dan sweep berkala dimulai bila `RS_BACKGROUND_JOBS` bernilai true (bawaan).
5. Pada tata letak root, C-03 start setelah C-02 start. C-03 tidak menjalankan migrasi: jika C-03 menjangkau basis data sebelum migrasi selesai, C-03 gagal dan `restart: unless-stopped` menjalankannya kembali (komentar di `compose.yaml`). C-03 menolak untuk start dengan kunci rahasia yang tidak dapat digunakan, dengan pengaturan eksekutor yang memungkinkan pemindaian berjalan lebih lama daripada barisnya, dan dengan ID worker yang sedang dilaporkan oleh worker lain yang masih aktif (§4.3).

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

