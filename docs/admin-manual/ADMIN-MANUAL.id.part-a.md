# Panduan Administrator RiftScope (Administrator Manual, RS-AM)

| Kolom | Nilai |
|---|---|
| ID Dokumen | RS-AM |
| Judul | Panduan Administrator RiftScope |
| Produk | RiftScope |
| Build yang didokumentasikan | `AppTerrace/RiftScope` commit `814d332` (2026-11-14) |
| Versi dokumen | 0.9 |
| Status | Draf untuk ditinjau: belum disetujui |
| Tanggal | 2026-11-15 |
| Klasifikasi | Terbatas: administrator pelanggan dan tim dukungan vendor |
| Pemilik | Kepala operasional produk (akan dikonfirmasi) |
| Bahasa | Bahasa Indonesia, terjemahan dari `ADMIN-MANUAL.en.md` versi 0.9. Jika terdapat perbedaan penafsiran, versi bahasa Inggris yang berlaku. |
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
2. Gambaran umum sistem untuk administrator
3. Perencanaan
4. Instalasi
5. Konfigurasi
6. Pengguna, peran, dan akses
7. Lisensi
8. Definisi dan pembaruan konten
9. Operasional
10. Daftar periksa penguatan keamanan
11. Pemecahan masalah

- Lampiran A. Pemeriksaan cakupan konfigurasi
- Lampiran B. Referensi perintah
- Lampiran C. Glosarium
- Lampiran D. Butir terbuka
- Lampiran E. Catatan verifikasi

## 1. Pendahuluan

### 1.1 Tujuan

Panduan ini menjelaskan cara memasang, mengonfigurasi, mengamankan, mengoperasikan, memutakhirkan, dan memulihkan RiftScope, platform web on-premises yang dapat berjalan terisolasi penuh dari jaringan (air-gapped) untuk uji penetrasi (penetration testing) yang *telah diotorisasi*. Setiap prosedur ditulis untuk build yang didokumentasikan (§1.4) dan telah diperiksa terhadap kode sumbernya.

**Sumber:** `README.md`, `deploy/README.md`

### 1.2 Sasaran pembaca

- **Administrator sistem pelanggan.** Anda mengelola host, Docker, dan jaringan, serta memegang peran RiftScope **Admin**. Anda memahami Linux, Docker Compose v2, dasar-dasar PostgreSQL, reverse proxy TLS, dan, jika Anda menggunakan single sign-on (SSO), OpenID Connect.
- **Staf dukungan vendor.** Anda membantu pelanggan memasang, mendiagnosis, dan memulihkan RiftScope.

Pengguna akhir (lead, tester, developer, client viewer) menggunakan Panduan Pengguna (RS-UM).

**Sumber:** `api/app/rbac.py`

### 1.3 Ruang lingkup

Termasuk dalam ruang lingkup:

- tiga jalur penerapan (deployment) yang disertakan dalam produk: berkas Docker Compose di root repositori, Coolify, dan pemindahan image ke host air-gapped;
- setiap pengaturan konfigurasi, administrasi pengguna dan peran, lisensi, dan pembaruan definisi;
- pemantauan, log, log audit, pencadangan, pemulihan, pemutakhiran (upgrade), rotasi rahasia, dan penonaktifan permanen (decommissioning);
- daftar periksa penguatan keamanan (hardening) dan pemecahan masalah.

Di luar ruang lingkup:

- cara merencanakan dan menjalankan asesmen (RS-UM);
- desain internal, model data, dan arsitektur keamanan (RS-TSD);
- Update Server (server pembaruan) milik vendor, penerbitan lisensi, dan penyimpanan kunci penandatanganan (US-AM, US-TSD);
- konfigurasi sistem pihak ketiga (penyedia identitas, relay SMTP, proxy TLS) di luar nilai yang dibutuhkan RiftScope.

**Sumber:** `deploy/README.md`

### 1.4 Build yang didokumentasikan

| Butir | Nilai |
|---|---|
| Repositori dan commit | `AppTerrace/RiftScope`, commit `814d332` (2026-11-14) |
| Versi yang dilaporkan instalasi (permintaan aktivasi, panggilan ke Update Server) | `0.1.0` (`APP_VERSION`) |
| Head skema basis data | Revisi Alembic `0040` |
| Image API, `compose.yaml` root | dibangun dari `api/Dockerfile`: `python:3.12-slim`, Node 22, Chromium (Debian), Playwright 1.49.1 |
| Image API, Coolify dan air-gapped | dibangun dari `deploy/Dockerfile.api`: `python:3.13-slim`, Node 22, Chromium, Playwright 1.49.1, klien PostgreSQL |
| Alat yang tertanam di kedua image API (upaya terbaik saat build) | Nuclei 3.11.1, jadx 1.5.1, apktool 2.11.1 dengan JRE headless, ZAP 2.17.0 |
| Image web | Tahap build Node 22, disajikan oleh `nginx:1.27-alpine` |
| Image basis data | `postgres:16-alpine` (`compose.yaml` root), `postgres:16` (Coolify, air-gapped) |
| Image MobSF | `opensecurity/mobile-security-framework-mobsf:latest` (`compose.yaml` root; dikomentari di berkas Coolify) |

**Sumber:** `api/app/__init__.py`, `api/alembic/versions/0040_review_flow.py`, `api/Dockerfile`, `deploy/Dockerfile.api`, `web/Dockerfile`, `deploy/Dockerfile.web`, `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`

### 1.5 Cara membaca prosedur

- Setiap prosedur memiliki ID `P-<AREA>-NN` dan bagian **Siapa**, **Kapan**, **Sebelum memulai**, **Langkah**, **Verifikasi**, **Jika gagal**, **Pembatalan / rollback**, dan **Sumber**. Area: INS (instalasi), CFG (konfigurasi), USR (pengguna), LIC (lisensi), DEF (definisi), KEY (rahasia dan kunci), OPS (operasional).
- Peringatan (`> **Peringatan:**`) ditempatkan sebelum langkah yang dikenainya. Bacalah sebelum Anda bertindak.
- Jalankan perintah shell di host Docker, dari root checkout (salinan kerja) RiftScope, yaitu direktori yang berisi `compose.yaml` dan `deploy/`, kecuali langkah menyebutkan lain.
- `docker compose` berarti plugin Docker Compose v2. Jalur `compose.yaml` root menggunakan `docker compose` biasa. Jalur air-gapped selalu menggunakan `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml` (lihat §4.3 untuk alasan `--env-file` diperlukan).
- Placeholder ditulis seperti `<like-this>`. `<base-url>` adalah nilai `RS_PUBLIC_URL`, misalnya `https://riftscope.example.org`.
- Label UI dicetak **tebal**, persis seperti yang ditampilkan aplikasi web (dalam bahasa Inggris). Menu ditulis sebagai **Grup → Halaman**: grup navigasinya adalah **Workspace**, **Assess**, **Govern**, dan **System**.
- Entri pemecahan masalah adalah `TS-NN` (§11), butir penguatan keamanan `HC-NN` (§10), dan butir terbuka `OI-NN` (Lampiran D).

**Sumber:** `web/src/lib/nav.ts`

### 1.6 Dokumen terkait

| ID | Judul | Gunakan untuk | Lokasi |
|---|---|---|---|
| RS-TSD | Dokumen Spesifikasi Teknis RiftScope | Arsitektur, model data, desain keamanan, penegakan peran (§7.3), format berkas yang diterima RiftScope (§6.3) | [RS-TSD](../tsd/TSD.en.md) |
| RS-UM | Panduan Pengguna RiftScope | Tugas menurut peran: proyek, target, pemindaian, temuan, laporan, client viewer | [RS-UM](../user-manual/USER-MANUAL.en.md) |
| US-AM | Panduan Administrator Update Server | Mengoperasikan Update Server milik vendor | Repositori `AppTerrace/UpdateServer`, `docs/admin-manual/ADMIN-MANUAL.en.md` |
| US-TSD | Dokumen Spesifikasi Teknis Update Server | Format tingkat kolom untuk lisensi, kunci lisensi, permintaan dan kunci aktivasi, bundel, serta API instans `/v1` (§6) | Repositori `AppTerrace/UpdateServer`, `docs/tsd/TSD.en.md` |
| — | Catatan penerapan | Bahan sumber untuk §4 dan §8 | `deploy/README.md` |
| — | Model lisensi | Edisi, fitur, batas, aktivasi | `docs/licensing.md` |
| — | Uji beban dan uji stres | Sumber ukuran server di §3.1 dan §9.8 | `docs/load-test-2026-11-13.md` |
| — | Alur pemindaian | Kolom dan peringatan pemantau pemindaian | `docs/scan-flow.md` |

Panduan ini adalah satu-satunya sumber acuan untuk referensi pengaturan (§5.2) serta matriks peran dan izin (§6.1).

**Sumber:** `deploy/README.md`, `docs/licensing.md`, `docs/load-test-2026-11-13.md`, `docs/scan-flow.md`

## 2. Gambaran umum sistem untuk administrator

### 2.1 Komponen

RiftScope berjalan sebagai sekumpulan kecil kontainer. Kontainer mana saja yang berjalan bergantung pada berkas compose yang Anda gunakan untuk penerapan.

| Layanan | Dibangun dari | Fungsinya | `compose.yaml` root | Coolify | Air-gapped |
|---|---|---|---|---|---|
| `db` | Image PostgreSQL 16 | Menyimpan setiap rekaman: pengguna, proyek, target, pemindaian, temuan, log audit, dokumen yang diunggah, laporan yang dihasilkan, rekaman lisensi, pengaturan, dan rahasia terenkripsi | ya | ya | ya |
| `api` | `api/Dockerfile` (root) atau `deploy/Dockerfile.api` | Aplikasi FastAPI di bawah `/api`. Setiap kali dimulai, kontainer ini menerapkan migrasi basis data (`alembic upgrade head`), membuat administrator pertama jika belum ada (`python -m app.seed`), lalu melayani di port 8000. Kontainer ini menjalankan pengirim notifikasi dan penyapuan berkala. Dalam mode `embedded`, kontainer ini juga mengeksekusi pemindaian dan analisis mendalam APK. Dalam setiap tata letak, kontainer ini sendiri yang mengirim uji ulang, permintaan **Test login**, dan pemeriksaan kepemilikan. | ya (pemindaian berjalan di `worker`) | ya (embedded) | ya (embedded) |
| `worker` | Image yang sama dengan `api`, perintah `python -m app.worker` | Mengambil pemindaian yang telah disetujui dari basis data lalu menjalankannya, memicu jadwal yang jatuh tempo, menjalankan analisis mendalam APK (MobSF, jadx, apktool, tinjauan AI) dan, jika diaktifkan, pemeriksaan definisi otomatis | ya | tidak | tidak |
| `mobsf` | `opensecurity/mobile-security-framework-mobsf:latest` | Mobile Security Framework, digunakan oleh analisis mendalam APK melalui REST API-nya | ya, di jaringan internal `mobsf` | opsional (dikomentari) | tidak |
| `web` | `web/Dockerfile` (root) atau `deploy/Dockerfile.web` | nginx: menyajikan aplikasi web satu halaman dan meneruskan `/api/` ke `api:8000` sebagai reverse proxy | ya | ya | ya |

```mermaid
flowchart LR
    user["Peramban"] --> tls["Reverse proxy TLS (milik Anda, atau milik Coolify)"]
    tls --> web["web: nginx, aplikasi web, proxy /api"]
    web --> api["api: FastAPI di port 8000"]
    api --> db["db: PostgreSQL 16"]
    worker["worker: python -m app.worker"] --> db
    api --> vol["volume konten /data/offline"]
    worker --> vol
    worker --> mobsf["mobsf: MobSF di jaringan internal"]
    worker -->|"lalu lintas pemindaian melalui proxy ruang lingkup"| targets["Target yang telah diotorisasi"]
    api -->|"uji ulang, Test login, pemeriksaan kepemilikan"| targets
    api -.->|"opsional, HTTPS, saat administrator memintanya"| us["Update Server vendor"]
```

Diagram ini menunjukkan tata letak `compose.yaml` root: peramban menjangkau `web` melalui proxy TLS Anda, `web` meneruskan panggilan API ke `api`, `api` dan `worker` berbagi basis data dan volume konten, `worker` mengirim lalu lintas pemindaian, dan `api` sendiri yang mengirim uji ulang, permintaan **Test login**, dan pemeriksaan kepemilikan (dalam tata letak Coolify dan air-gapped tidak ada `worker`, dan `api` yang mengerjakan tugasnya).

**Sumber:** `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/Dockerfile`, `deploy/Dockerfile.api`, `deploy/nginx.conf`, `api/app/main.py`, `api/app/worker.py`, `api/app/scanning/retest.py`, `api/app/routers/targets.py`, `api/app/verification.py`

### 2.2 Lokasi data

| Data | Tempat penyimpanannya | Catatan |
|---|---|---|
| Semua rekaman, termasuk Rules of Engagement (RoE) dan surat otorisasi yang diunggah, dokumen spesifikasi, laporan yang dihasilkan, rekaman lisensi, ID instalasi, tanggal tertinggi yang pernah dilihat jam lisensi, pengaturan pembaruan, dan rahasia terenkripsi | PostgreSQL, volume `db-data`, dipasang di `/var/lib/postgresql/data` dalam `db` | Cadangkan dengan `pg_dump` (§9.4). |
| Konten bundel v1 yang telah diverifikasi | `<RS_OFFLINE_DATA_DIR>/<bundle_version>/` | `RS_OFFLINE_DATA_DIR` bernilai `/data/offline` di setiap berkas compose. |
| Paket definisi dari bundel v2 atau dari Update Server | `<RS_OFFLINE_DATA_DIR>/packages/<package>/<sequence>/` | Empat rilis terbaru dari setiap paket disimpan di disk. |
| Template Nuclei yang diunggah | `<RS_OFFLINE_DATA_DIR>/nuclei-templates-uploaded` | |
| APK yang menunggu analisis mendalam | `<RS_OFFLINE_DATA_DIR>/apk-jobs` | Dihapus ketika pekerjaannya selesai, gagal, atau dibatalkan. |
| Volume konten | `content-data` (`compose.yaml` root), `offline-data` (Coolify, air-gapped), dipasang di `/data/offline` | Dipakai bersama oleh `api` dan `worker`. Cadangkan dengan `tar` (§9.4). |
| Unggahan yang sedang berlangsung (berkas yang dikirim per bagian) | `/tmp/riftscope-uploads` di dalam `api` | Tidak persisten. Unggahan yang menganggur selama satu jam dibuang. |
| Pengaturan dan rahasia | `.env` (root), `deploy/offline.env` (air-gapped), variabel lingkungan (environment variable) Coolify (Coolify) | Simpan secara terpisah dan aman (§3.4, §9.4). |
| Kunci vendor yang tertanam di image | `api/vendor-keys/*.pem`, disalin ke `/app/vendor-keys` di dalam image | Hanya kunci publik. |
| Log | Keluaran standar dan galat kontainer, disimpan oleh driver logging Docker | §9.2 |

Kontainer MobSF tidak memiliki volume: RiftScope menghapus setiap pemindaian dari MobSF setelah membaca laporannya (kecuali `RS_MOBSF_KEEP_SCANS=true`).

**Sumber:** `api/app/models.py` (`Document`, `SpecDocument`, `Report`, `LicenseRecord`, `SystemState`), `api/app/offline/service.py`, `api/app/offline/packages.py` (`KEEP_RELEASES`, `root_dir`), `api/app/scanning/nuclei.py`, `api/app/apk/pipeline.py`, `api/app/staging.py`, `api/app/offline/trust.py`, `compose.yaml`

### 2.3 Alur jaringan dan port

Masuk:

| Port | Layanan | Diekspos oleh | Tujuan |
|---|---|---|---|
| 80/tcp (kontainer) | `web` | Root: port host 8080 di semua antarmuka, dari `docker-compose.override.yml`. Air-gapped: port host `${RS_HTTP_PORT:-8080}`. Coolify: tanpa port host; proxy Coolify merutekan domain ke port kontainer 80. | Aplikasi web dan `/api` |
| 8000/tcp (kontainer) | `api` | Tidak dipublikasikan | Hanya dijangkau oleh `web` |
| 5432/tcp (kontainer) | `db` | Root: `127.0.0.1:5432` di host, dari `docker-compose.override.yml`. Lainnya: tidak dipublikasikan. Air-gapped: `db` hanya berada di jaringan `internal: true` bernama `data`. | Basis data |
| 8000/tcp (kontainer) | `mobsf` | Tidak dipublikasikan; hanya berada di jaringan `internal: true` bernama `mobsf` (root) | REST API MobSF untuk `api` dan `worker` |

Keluar, saat berjalan:

| Dari | Ke | Kapan |
|---|---|---|
| `worker` (root) atau `api` (Coolify, air-gapped) | Target yang telah diotorisasi, melalui proxy ruang lingkup (scope proxy) per pemindaian milik RiftScope | Hanya untuk pemindaian yang telah disetujui |
| `api` (setiap tata letak) | Target: uji ulang suatu temuan dan **Test login**, dengan penegakan ruang lingkup yang sama seperti pemindaian; untuk verifikasi kepemilikan, rekaman DNS TXT `_riftscope.<host>` dan berkas `/.well-known/riftscope-challenge.txt` di target | Ketika pengguna memulai uji ulang, memilih **Test login**, atau memeriksa kepemilikan melalui DNS atau well-known (OI-RA-01) |
| `api` | `RS_UPDATE_SERVER_URL` melalui HTTPS | **Activate online** dan **Check for updates**, ketika administrator menekannya; tidak pernah ketika `RS_AIR_GAPPED=true` |
| Pengeksekusi pemindaian (`worker` atau `api` embedded) | `RS_UPDATE_SERVER_URL` melalui HTTPS | Pemeriksaan definisi otomatis, hanya setelah administrator mengaktifkannya |
| `api` | Penyedia identitas OIDC Anda melalui HTTPS | Single sign-on (discovery, pertukaran token) |
| `api` | Relay SMTP (`RS_SMTP_HOST:RS_SMTP_PORT`) | Notifikasi email |
| `api` | URL webhook, Jira, atau GitHub | Notifikasi dan sinkronisasi pelacak isu (issue tracker); hanya https dan alamat publik kecuali dilonggarkan (§5.5) |
| `api`, dan `worker` untuk tinjauan APK | Model yang di-host sendiri (`RS_AI_BASE_URL`) atau API Anthropic yang di-host | Hanya ketika `RS_AI_MODE` bernilai `self_hosted` atau `anthropic` |
| `mobsf` | Tidak ada (jaringan internal) | Tanpa itu, MobSF akan mencari domain yang disebutkan suatu aplikasi |

Saat build, Dockerfile mengunduh image dasar, paket Debian, paket Python (PyPI), paket npm, Node dari `deb.nodesource.com`, Nuclei, jadx, dan ZAP dari rilis GitHub, serta apktool dari Bitbucket (§3.2).

**Sumber:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `deploy/README.md` (*Network posture*), `api/app/offline/online.py`, `api/app/offline/agent.py`, `api/app/notify.py`, `api/app/outbound.py`, `api/app/routers/oidc.py`, `api/app/routers/findings.py` (`retest_finding_endpoint`), `api/app/scanning/retest.py` (`launch_retest`), `api/app/routers/targets.py` (`test_target_auth`), `api/app/verification.py`, `api/Dockerfile`, `deploy/Dockerfile.api`

### 2.4 Mode pengembangan dan produksi

`RS_ENV` memilih mode. Nilai `development`, `dev`, `local`, `test`, `testing`, dan `ci` (huruf besar atau kecil) berarti mode *pengembangan*. Nilai lain apa pun, termasuk salah ketik seperti `prod` atau `staging`, berarti mode *produksi*.

| Pemeriksaan | Pengembangan | Produksi |
|---|---|---|
| `RS_SECRET_KEY` yang diawali `change-me` (placeholder dari berkas contoh) | Ditolak | Ditolak |
| `RS_SECRET_KEY` yang diawali `dev-`, atau lebih pendek dari 32 karakter | Diterima | Ditolak |
| `RS_TRUST_DEV_VENDOR_KEY=true`, atau `RS_VENDOR_PUBLIC_KEY` diisi kunci pengembangan | Kunci pengembangan dipercaya | Ditolak saat start-up |
| `RS_UPDATE_SERVER_URL` dengan `http://` | Diterima | Ditolak saat start-up |

Tidak ada hal lain yang bergantung pada mode.

> **Peringatan:** `compose.yaml` root meneruskan `RS_ENV: ${RS_ENV:-development}` dan `.env.example` menetapkan `RS_ENV=development`, sehingga instalasi Compose berjalan dalam mode pengembangan kecuali Anda mengubahnya (OI-01). Berkas Coolify dan air-gapped menetapkan `RS_ENV: production`, dan `deploy/Dockerfile.api` memiliki nilai bawaan (default) `production`.

**Sumber:** `api/app/config.py` (`_DEVELOPMENT_ENVS`, `Settings.secret_key_problem`), `api/app/offline/trust.py` (`problem`, `trusted`), `api/app/offline/online.py` (`problem`), `api/tests/test_startup_guards.py`, `compose.yaml`, `.env.example`, `deploy/Dockerfile.api`

## 3. Perencanaan

### 3.1 Kebutuhan sistem

**Platform.** Host Linux dengan Docker Engine dan plugin Docker Compose v2. Dockerfile API mengunduh build Nuclei `linux_amd64`, jadi rencanakan host x86-64; sumber tidak menjelaskan arsitektur lain (OI-12).

**Isi image.** Kedua image API memuat Chromium, Node 22, dan Playwright untuk laporan PDF, font web yang disertakan, Nuclei, jadx, apktool dengan JRE headless, dan ZAP. Sumber tidak menyebutkan ukuran image, kecuali bahwa ZAP menambah sekitar 250 MB (OI-12). Image MobSF disebut berukuran besar dan ditarik (pull) pada start pertama.

**Kapasitas terukur.** Satu-satunya pengukuran berasal dari uji beban tanggal 2026-11-12/13:

- Uji ini dijalankan terhadap commit `1dfa8b2`, build yang lebih lama daripada build yang didokumentasikan, dengan API, PostgreSQL 16, nginx, dan generator beban dijalankan secara native (tanpa Docker), masing-masing disematkan ke satu core sendiri pada mesin 4 core, 16 GB (core Intel Xeon 2,1 GHz). Set datanya berisi 201 pengguna, 403 target, 1.360 pemindaian, 16.006 temuan, 138 laporan, dan 20.000 entri audit.
- Setelah batas penerimaan permintaan (admission limit) dan paging di sisi server ditambahkan, satu proses API melayani 200 pengguna bersamaan pada p95 186 ms, 300 pada p95 0,7 s, dan 400 pada p95 1,8 s tanpa galat; pada 800, 47 % permintaan dijawab `503` dan pemeriksaan kesehatan (health check) tetap menjawab. Memori API sebesar 0,2–0,5 GB per proses.
- Satu proses API menggunakan satu core CPU, berapa pun ukuran host-nya.

Ukuran server dalam laporan itu diturunkan dari build yang lebih lama dan, menurut laporan itu sendiri, kini dapat menampung sepuluh kali lipat pengguna atau lebih:

| Layanan | Hingga ~20 pengguna bersamaan (diukur sebelum perbaikan) | ~60 pengguna bersamaan (tiga proses API dalam laporan) | Dasar dalam laporan |
|---|---|---|---|
| `api` | 2 vCPU, 4 GB RAM | 4 vCPU, 8 GB RAM | Core kedua untuk rendering PDF dan hashing saat masuk; sekitar 1 GB tambahan per laporan besar yang sedang dirender |
| `db` | 1 vCPU, 2 GB RAM, SSD 20 GB | 2 vCPU, 4 GB RAM, SSD 50 GB | 197 MB di disk untuk data uji; laporan tersimpan 0,5–1,8 MB per laporan |
| `web` | 0,5 vCPU, 256 MB | 0,5 vCPU, 256 MB | 6 % dari satu core pada 415 permintaan/s |
| `worker` | 2 vCPU, 4 GB RAM | 4 vCPU, 8 GB RAM, disk kerja 10 GB | Pemeriksaan bawaan diukur; angka ZAP dan jadx adalah perkiraan dari nilai bawaan |
| `mobsf` | 2 vCPU, 4–8 GB RAM | sama | Perkiraan dari panduan upstream; tidak dijalankan dalam uji |
| Semua dalam satu host | 4 vCPU, 8 GB tanpa MobSF; 8 vCPU, 16 GB dengan MobSF, ZAP, dan dekompilasi APK | 8 vCPU, 16–24 GB | |

**Memori dan disk per tugas berdasarkan nilai bawaan.** Setiap pemindaian berjalan yang menyertakan ZAP menambah heap ZAP sebesar `RS_ZAP_MEMORY_MB` (1024 MB). Satu analisis mendalam APK berjalan pada satu waktu per pengeksekusi dan dapat menggunakan heap sebesar `RS_APK_DECOMPILE_MEMORY_MB` (2048 MB) per dekompiler serta disk sebesar `RS_APK_DECOMPILE_DISK_MB` (4096 MB) per dekompiler. Bundel konten dapat berukuran hingga 2 GB; rencanakan ruang sementara di kontainer `api` untuk unggahan dan untuk membongkarnya.

**Tidak disebutkan oleh sumber.** Disk untuk image, pertumbuhan volume konten, pertumbuhan basis data per bulan pemakaian, dan kebutuhan MobSF tidak memiliki angka terukur (OI-12). Ukurlah pada sistem Anda sendiri saat penerimaan (AC-AM-04).

**Sumber:** `docs/load-test-2026-11-13.md` (§1, §2, §5, §8), `deploy/README.md` (*ZAP*, *APK deep analysis*), `api/Dockerfile`, `deploy/Dockerfile.api`, `api/app/config.py`, `api/app/uploads.py` (`MAX_BUNDLE_BYTES`), `api/app/apk/pipeline.py`

### 3.2 Kebutuhan jaringan

**Masuk.** Pengguna memerlukan HTTPS ke proxy TLS Anda, yang meneruskan ke layanan `web` (§5.3). Tidak ada hal lain yang perlu dapat dijangkau dari luar host.

**Saat build (hanya host build yang terhubung).** Membangun image akan mengunduh:

- image dasar: `python`, `node`, `nginx`, `postgres`, dan `ghcr.io/astral-sh/uv:0.5.11`;
- paket Debian, skrip penyiapan Node 22 dari `deb.nodesource.com`, paket Python dari PyPI (`api/uv.lock`), dan paket npm (Playwright, pnpm, dan dependensi aplikasi web);
- Nuclei, jadx, dan ZAP dari rilis GitHub, serta apktool dari Bitbucket.

Jika Nuclei, jadx, apktool, atau ZAP tidak dapat diunduh, build mencetak baris `WARNING:` dan melanjutkan tanpa alat tersebut (TS-36).

**Saat berjalan.** RiftScope tidak memerlukan akses internet untuk operasinya sendiri. Izinkan hanya yang Anda gunakan:

| Kebutuhan | Izinkan dari | Ke |
|---|---|---|
| Pemindaian (wajib untuk setiap pemindaian) | Pemindaian: `worker` (root) atau `api` (Coolify, air-gapped). Uji ulang dan **Test login**: `api` | Hanya target proyek Anda yang telah diotorisasi (HC-04) |
| Verifikasi kepemilikan melalui DNS atau berkas well-known | `api` | DNS, serta HTTP atau HTTPS ke origin setiap target yang sedang diverifikasi (OI-RA-01) |
| Aktivasi daring dan pemeriksaan definisi (opsional) | `api`; ditambah pengeksekusi pemindaian untuk pemeriksaan otomatis | Host di `RS_UPDATE_SERVER_URL`, port 443 |
| Single sign-on (opsional) | `api` | Penyedia identitas Anda |
| Email (opsional) | `api` | Relay SMTP Anda |
| Webhook dan pelacak isu (opsional) | `api` | Host webhook, Jira, atau GitHub |
| AI berbasis model (opsional) | `api`, dan `worker` untuk tinjauan APK | `RS_AI_BASE_URL`, atau API Anthropic yang di-host |

**Sumber:** `api/Dockerfile`, `deploy/Dockerfile.api`, `web/Dockerfile`, `deploy/Dockerfile.web`, `api/uv.lock`, `deploy/README.md` (*Network posture*), `api/app/scanning/retest.py`, `api/app/routers/targets.py` (`test_target_auth`), `api/app/verification.py`

### 3.3 Memilih jalur penerapan

| | `compose.yaml` root (§4.1) | Coolify (§4.2) | Air-gapped (§4.3) |
|---|---|---|---|
| Gunakan ketika | Host terhubung yang Anda kelola, dengan proxy TLS Anda sendiri | Anda menjalankan Coolify; Coolify yang membangun image, membuat rahasia, dan mengakhiri TLS | Host tidak memiliki akses internet, atau tidak boleh memilikinya |
| Image | Dibangun di host dari `api/Dockerfile` dan `web/Dockerfile` | Dibangun oleh Coolify dari `deploy/Dockerfile.api` dan `deploy/Dockerfile.web` | Dibangun di host terhubung dari Dockerfile di `deploy/`, disimpan, dibawa menyeberang, lalu dimuat |
| Layanan | `db`, `api`, `worker`, `mobsf`, `web` | `db`, `api`, `web` (MobSF opsional, dikomentari) | `db`, `api`, `web` |
| Pemindaian berjalan di | `worker` (`RS_SCAN_WORKER=external`) | `api` (embedded) | `api` (embedded) |
| `RS_ENV` | Dari `.env`; nilai bawaannya `development` (tetapkan `production`) | `production` | `production` |
| `RS_AIR_GAPPED` | `false` (tidak ditetapkan) | `true`, diwarisi dari image (OI-03) | `true` |
| Aktivasi daring dan pemeriksaan definisi | Tersedia ketika `RS_UPDATE_SERVER_URL` ditetapkan | Tidak tersedia sebagaimana dikirimkan (OI-03) | Tidak tersedia |
| Sumber rahasia | `.env` | Coolify (variabel `SERVICE_*`) | `deploy/offline.env` |
| Pengaturan yang dapat Anda ubah tanpa menyunting berkas compose | Hanya variabel yang disebutkan `compose.yaml` (§5.1) | Hanya variabel yang disebutkan berkas Coolify (§5.1, OI-04) | Variabel `RS_` apa pun, di `deploy/offline.env` |
| Port host | 8080, dari `docker-compose.override.yml` | Tidak ada (proxy Coolify) | `RS_HTTP_PORT` (8080) |
| Kebijakan restart | Hanya `worker` dan `mobsf` (OI-07; perbaiki dengan P-CFG-02) | Tidak ada di berkas; penanganan oleh Coolify sendiri belum diverifikasi (OI-RA-03) | Semua layanan `unless-stopped` |

**Sumber:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `deploy/Dockerfile.api`, `deploy/README.md`

### 3.4 Rahasia yang perlu disiapkan

| Rahasia | Digunakan oleh | Cara membuatnya | Tempat Anda menetapkannya | Catatan |
|---|---|---|---|---|
| Rahasia sesi `RS_SECRET_KEY` | `api` dan `worker` (nilai yang sama) | `openssl rand -hex 32` | Root: `.env`. Air-gapped: `deploy/offline.env`. Coolify: dibuat sebagai `SERVICE_PASSWORD_64_SECRETKEY`. | Menandatangani sesi dan menjadi dasar penurunan kunci yang mengenkripsi kredensial target tersimpan, rahasia penandatanganan webhook, token pelacak isu, dan token Update Server. Kehilangan nilai ini membuat semua itu tidak dapat didekripsi (§9.7). Simpan salinannya terpisah dari cadangan basis data. |
| Kata sandi basis data | `db`, dan di dalam `RS_DATABASE_URL` | `openssl rand -hex 24` | Root: `RS_DB_PASSWORD`. Air-gapped: `POSTGRES_PASSWORD`. Coolify: dibuat sebagai `SERVICE_PASSWORD_POSTGRES`. | Diterapkan oleh image PostgreSQL hanya saat volume data pertama kali diinisialisasi (P-KEY-02). Heksadesimal menghindari karakter yang perlu di-escape dalam URL basis data. |
| Kunci API MobSF `RS_MOBSF_API_KEY` | `api`, `worker`, `mobsf` | `openssl rand -hex 32` | Root: `.env` (wajib: Compose menolak start tanpanya). Coolify: hanya jika Anda mengaktifkan MobSF. | |
| Kata sandi administrator pertama `RS_ADMIN_PASSWORD` | Seeding, sekali | Minimal 12 karakter, tidak diawali `change-me`; atau biarkan kosong | Root: `.env`. Air-gapped: `deploy/offline.env`. Coolify: dibuat sebagai `SERVICE_PASSWORD_ADMIN`. | Kosong atau tidak dapat dipakai: kata sandi dibuat dan dicetak sekali di log `api` (§4.4). |
| Rahasia klien OIDC, kata sandi SMTP, kunci API AI | `api` (dan `worker` untuk tinjauan AI) | Dari penyedianya | `RS_OIDC_CLIENT_SECRET`, `RS_SMTP_PASSWORD`, `RS_AI_API_KEY` | Opsional. |
| Kunci publik vendor | `api` (dan `worker`) | Dari vendor, melalui kanal yang Anda percayai | Tertanam di image (`api/vendor-keys/`) atau `RS_VENDOR_PUBLIC_KEY` | Bukan rahasia, tetapi menentukan lisensi dan bundel mana yang dipercaya. Bandingkan ID kuncinya dengan ID yang dinyatakan vendor Anda (P-INS-06). |
| Sertifikat dan kunci TLS | Reverse proxy Anda | Otoritas sertifikat Anda | Di luar RiftScope | Coolify memperolehnya secara otomatis. |

Pastikan setiap berkas env hanya dapat dibaca oleh pemiliknya (`chmod 600`). Variabel lingkungan dapat dilihat oleh siapa pun yang dapat menjalankan `docker inspect` di host, jadi perlakukan akses Docker sebagai akses administratif (HC-17).

**Sumber:** `.env.example`, `deploy/offline.env.example`, `deploy/docker-compose.coolify.yml`, `compose.yaml`, `api/app/config.py`, `api/app/crypto.py`, `api/app/seed.py`, `api/app/offline/online.py` (`_store_token`), `api/app/notify.py` (`channel_secret`), `api/app/trackers/service.py` (`client_for`)

## 4. Instalasi

### 4.1 Memasang dengan Docker Compose

#### P-INS-01 Memasang dengan Docker Compose

**Siapa:** administrator host dengan akses shell, Docker, dan kode sumber RiftScope.
**Kapan:** instalasi pertama pada host yang memiliki akses internet.
**Sebelum memulai:**
- Host seperti pada §3.1 dengan Docker Engine dan plugin Compose v2 (`docker compose version` mencetak sebuah versi).
- Kode sumber RiftScope pada commit rilis (untuk panduan ini, `814d332`), dan akses keluar untuk build (§3.2).
- Rahasia dari §3.4, kunci publik vendor sebagai berkas PEM (kecuali vendor Anda menyediakannya dalam keadaan tertanam), dan nama DNS yang akan dibuka pengguna.

**Langkah:**

1. Masuk ke root checkout: `cd <riftscope-checkout>`.

   > **Peringatan:** Salin hanya kunci publik. Berkas apa pun di bawah `api/vendor-keys/` ikut tertanam di dalam image.

2. Jika Anda memiliki kunci publik vendor sebagai berkas, tanamkan ke dalam build (disarankan: kunci yang tertanam tidak dapat diganti melalui konfigurasi): `cp <vendor-public-key>.pem api/vendor-keys/vendor.pem`.
3. Buat berkas pengaturan: `cp .env.example .env`, lalu `chmod 600 .env`.
4. Buat nilai-nilainya: jalankan `openssl rand -hex 32` dua kali dan `openssl rand -hex 24` sekali.

   > **Peringatan:** `RS_DB_PASSWORD` hanya diterapkan saat volume basis data dibuat. Mengubahnya kemudian akan memutus koneksi, kecuali Anda juga mengubahnya di dalam PostgreSQL (P-KEY-02).

5. Sunting `.env` dan tetapkan setidaknya:

   ```text
   RS_SECRET_KEY=<first 64-character value>
   RS_MOBSF_API_KEY=<second 64-character value>
   RS_DB_PASSWORD=<48-character value>
   RS_ENV=production
   RS_PUBLIC_URL=https://<riftscope-host>
   RS_ADMIN_EMAIL=<admin-email>
   RS_ADMIN_PASSWORD=
   ```

   Jika Anda melewati langkah 2, tetapkan `RS_VENDOR_PUBLIC_KEY` ke PEM lengkap dari vendor, di dalam tanda kutip ganda, dengan mempertahankan jeda barisnya. `RS_UPDATE_SERVER_URL`, single sign-on, dan email dapat ditetapkan sekarang atau nanti (§5.4, §5.5).
6. Untuk produksi, buat `compose.site.yaml` dan baris `COMPOSE_FILE` sekarang (P-CFG-02). Berkas ini menambahkan kebijakan restart yang tidak dimiliki `compose.yaml` untuk `db`, `api`, dan `web`, serta pengikatan port host yang Anda inginkan.
7. Bangun dan jalankan: `docker compose up -d --build`. Start pertama menarik image MobSF, yang berukuran besar.
8. Tunggu hingga API menjawab di port host (8080 kecuali Anda mengubahnya di langkah 6): `curl -fsS http://localhost:8080/api/health`. Ulangi hingga perintah itu mencetak `{"status":"ok"}`.
9. Jika Anda membiarkan `RS_ADMIN_PASSWORD` kosong, baca kata sandi yang dibuat: `docker compose logs api | grep "Seeded admin"`.
10. Pasang proxy TLS Anda di depan port host (P-CFG-03), lalu lanjutkan dengan P-INS-05 dan P-INS-06.

**Verifikasi:**
- `docker compose ps` menampilkan `db` sebagai `healthy` dan `api`, `worker`, `mobsf`, serta `web` sedang berjalan.
- `docker compose logs worker | grep "scan worker 'worker' started"` mencetak setidaknya satu baris (satu baris per start worker).
- Langkah 8 mencetak `{"status":"ok"}`.

**Jika gagal:** TS-01 jika Compose menolak start; TS-02 hingga TS-08 jika `api` berhenti (`docker compose logs api`); TS-09 hingga TS-11 jika `worker` terus-menerus restart (`docker compose logs worker`); TS-12 untuk galat basis data; TS-36 jika suatu alat tidak ada.
**Pembatalan / rollback:** `docker compose down` menghapus kontainer dan mempertahankan volume.

> **Peringatan:** `docker compose down -v` juga menghapus volume `db-data` dan `content-data`: setiap rekaman dan semua konten yang telah diimpor.

Untuk memulai lagi dari awal, jalankan `docker compose down -v`, perbaiki `.env`, lalu ulangi dari langkah 7.
**Sumber:** `README.md` (*Quick start*), `compose.yaml`, `docker-compose.override.yml`, `.env.example`, `api/Dockerfile`, `api/app/seed.py`, `api/app/offline/trust.py`, `.github/workflows/ci.yml` (uji asap compose)

### 4.2 Menerapkan di Coolify

#### P-INS-02 Menerapkan di Coolify

**Siapa:** administrator Coolify.
**Kapan:** instalasi self-hosted yang terhubung dan dikelola oleh Coolify.
**Sebelum memulai:**
- Server Coolify yang dapat membangun image (memerlukan akses saat build seperti pada §3.2) dan dapat membaca repositori RiftScope pada commit rilis.
- Kunci publik Ed25519 milik vendor (PEM lengkap), kecuali build Anda sudah memilikinya di bawah `api/vendor-keys/`.
- Pahami batasan berkas yang dikirimkan: image `api` menetapkan `RS_AIR_GAPPED=true` dan berkas Coolify tidak menimpanya, sehingga **Activate online**, **Check for updates**, dan mode AI yang di-host tidak tersedia (OI-03); dan berkas tersebut tidak menyebutkan variabel single sign-on maupun SMTP, sehingga pengaturan itu tidak sampai ke kontainer `api` (apakah Coolify meneruskan variabel yang tidak disebutkan berkas belum diverifikasi, OI-04).

**Langkah:**

1. Di Coolify, tambahkan resource **Docker Compose** untuk repositori dengan **Base directory** `/` dan **Compose file** `deploy/docker-compose.coolify.yml`. Ketiga label tebal ini adalah label antarmuka Coolify sendiri, sebagaimana disebutkan dalam `deploy/README.md`, bukan label RiftScope.
2. Sebelum penerapan pertama, tetapkan variabel lingkungan `RS_VENDOR_PUBLIC_KEY` ke kunci publik vendor (PEM lengkap, beberapa baris). Secara opsional, tetapkan `RS_ADMIN_EMAIL` (nilai bawaan `admin@riftscope.local`), `RS_AI_MODE`, `RS_APK_MAX_MB`, dan `RS_APK_REVIEW_HOSTED`.
3. Jika Anda memerlukan pengaturan yang tidak disebutkan berkas tersebut (misalnya `RS_SMTP_HOST`, `RS_OIDC_ISSUER`, atau `RS_AIR_GAPPED: "false"` untuk menggunakan Update Server), tambahkan pengaturan itu ke blok `environment:` milik layanan `api` di `deploy/docker-compose.coolify.yml`, pada branch yang diterapkan Coolify, dengan bentuk yang sama seperti entri yang sudah ada, misalnya `RS_SMTP_HOST: "${RS_SMTP_HOST:-}"`. Lalu tetapkan nilainya di Coolify.
4. Untuk menggunakan MobSF, ikuti komentar di berkas tersebut: hapus tanda komentar pada layanan `mobsf` dan jaringan `mobsf` di akhir berkas, tambahkan `networks: [default, mobsf]` ke layanan `api`, lalu tetapkan `RS_MOBSF_URL=http://mobsf:8000` dan `RS_MOBSF_API_KEY=<long random string>` di Coolify.
5. Terapkan. Coolify membangun kedua image, menjalankan PostgreSQL, membuat `SERVICE_PASSWORD_64_SECRETKEY` (rahasia sesi), `SERVICE_USER_POSTGRES` dan `SERVICE_PASSWORD_POSTGRES` (kredensial basis data), serta `SERVICE_PASSWORD_ADMIN` (administrator pertama), dan memberi `web` sebuah domain dengan TLS.
6. Baca `SERVICE_PASSWORD_ADMIN` di variabel lingkungan Coolify lalu masuk (P-INS-05). Jika log `api` memuat `RS_ADMIN_PASSWORD is a placeholder or shorter than 12 characters`, nilai yang dibuat Coolify tidak dipakai: gunakan kata sandi yang ditampilkan baris log `Seeded admin … with generated password: …` (TS-13, OI-17).

**Verifikasi:** Coolify melaporkan `api` sehat (pemeriksaan kesehatannya menjalankan `curl -fsS http://localhost:8000/api/health` di dalam kontainer); `https://<domain>/api/health` mengembalikan `{"status":"ok"}`; domain tersebut menampilkan **Sign in to RiftScope**.
**Jika gagal:** TS-05 atau TS-06 (kunci vendor), TS-12 (basis data), TS-26 (fungsi daring tidak ada).
**Pembatalan / rollback:** hentikan atau hapus resource di Coolify. Volume `db-data` dan `offline-data` miliknya menyimpan semua data; hapus volume itu hanya ketika datanya tidak diperlukan lagi.
**Sumber:** `deploy/README.md` (*Deploy on Coolify*), `deploy/docker-compose.coolify.yml`, `deploy/Dockerfile.api`, `api/app/seed.py`

### 4.3 Instalasi air-gapped

Jalur air-gapped membangun image di host yang terhubung, membawanya menyeberangi celah isolasi, dan menjalankannya di host tanpa rute internet. Sistem yang berjalan tidak menghubungi layanan vendor mana pun: `deploy/docker-compose.offline.yml` menetapkan `RS_AIR_GAPPED: "true"`, lisensi dipasang dari berkas atau kunci, dan definisi tiba sebagai berkas bundel.

#### P-INS-03 Membangun dan memindahkan image

**Siapa:** administrator dengan host build yang terhubung.
**Kapan:** sebelum instalasi air-gapped, dan untuk setiap pemutakhiran.
**Sebelum memulai:**
- Docker Engine dan Compose v2 di host build, kode sumber RiftScope pada commit rilis, dan akses keluar untuk build (§3.2).
- PEM kunci publik vendor (disarankan: tanamkan ke dalam build), media lepasan, serta lisensi dan bundel pertama dari vendor Anda.

**Langkah:**

1. Masuk ke root checkout: `cd <riftscope-checkout>`.

   > **Peringatan:** Salin hanya kunci publik. Berkas apa pun di bawah `api/vendor-keys/` ikut tertanam di dalam image.

2. Tanamkan kunci vendor ke dalam build: `cp <vendor-public-key>.pem api/vendor-keys/vendor.pem`.
3. Bangun: `docker compose -f deploy/docker-compose.offline.yml build`. Perintah ini menghasilkan `riftscope/api:offline` dan `riftscope/web:offline`. Periksa keluarannya untuk baris `WARNING:` (TS-36).
4. Pastikan image basis data tersedia secara lokal: `docker pull postgres:16`. Build tidak menariknya, dan `docker save` gagal tanpanya (OI-18).
5. Simpan ketiga image:

   ```bash
   docker save riftscope/api:offline riftscope/web:offline postgres:16 \
     | gzip > riftscope-images.tar.gz
   sha256sum riftscope-images.tar.gz > riftscope-images.tar.gz.sha256
   ```

6. Salin ke media: `riftscope-images.tar.gz`, `riftscope-images.tar.gz.sha256`, seluruh direktori `deploy/`, berkas atau kunci lisensi, dan bundel pertama.

**Verifikasi:** `docker image ls riftscope/api:offline` dan `docker image ls riftscope/web:offline` masing-masing mencantumkan satu image, dan media berisi berkas-berkas dari langkah 6.
**Jika gagal:** jika langkah 5 melaporkan bahwa suatu image tidak ada, ulangi langkah 3 atau 4. Jika langkah 3 melaporkan bahwa berkas env `deploy/offline.env` tidak ditemukan, jalankan `cp deploy/offline.env.example deploy/offline.env` lalu ulangi langkah 3 (OI-RA-02). Untuk alat yang tidak ada, lihat TS-36.
**Pembatalan / rollback:** hapus arsipnya dan jalankan `docker image rm riftscope/api:offline riftscope/web:offline`.
**Sumber:** `deploy/README.md` (§1, §2, *Which key is trusted*), `deploy/docker-compose.offline.yml`, `deploy/Dockerfile.api`, `deploy/Dockerfile.web`, `api/vendor-keys/README.md`

#### P-INS-04 Memasang di host air-gapped

**Siapa:** administrator host di host air-gapped.
**Kapan:** instalasi pertama tanpa akses internet.
**Sebelum memulai:**
- Docker Engine dan Compose v2 terpasang di host dari sumber internal Anda.
- Media dari P-INS-03, rahasia dari §3.4 (buat dengan `openssl rand` di mesin tepercaya mana pun jika host tidak memilikinya), dan URL yang akan dibuka pengguna.

**Langkah:**

1. Salin direktori `deploy/`, `riftscope-images.tar.gz`, dan `riftscope-images.tar.gz.sha256` ke satu direktori di host, misalnya `<install-dir>` (sehingga `<install-dir>/deploy` ada), lalu `cd <install-dir>`.
2. Periksa hasil pemindahan: `sha256sum -c riftscope-images.tar.gz.sha256`.
3. Muat image: `docker load < riftscope-images.tar.gz`.
4. Buat berkas pengaturan: `cp deploy/offline.env.example deploy/offline.env`, lalu `chmod 600 deploy/offline.env`.

   > **Peringatan:** Ganti atau hapus blok placeholder `RS_VENDOR_PUBLIC_KEY`. Nilai yang bukan kunci PEM yang valid membuat API gagal dimulai, bahkan ketika kunci sudah tertanam di image (TS-05).

5. Sunting `deploy/offline.env` dan tetapkan `RS_SECRET_KEY` (64 karakter heksadesimal), `RS_VENDOR_PUBLIC_KEY` (PEM lengkap dalam tanda kutip ganda, atau hapus entrinya jika kunci sudah tertanam), `POSTGRES_PASSWORD` (48 karakter heksadesimal), `RS_ADMIN_EMAIL`, `RS_ADMIN_PASSWORD` (kosong, atau minimal 12 karakter; placeholder dari contoh tidak pernah dipakai), `RS_PUBLIC_URL=https://<riftscope-host>`, `RS_COOKIE_SECURE=` (kosong), dan `RS_HTTP_PORT` (nilai bawaan `8080`). Pengaturan `RS_` lain apa pun dari §5.2 boleh ditambahkan ke berkas ini.

   > **Peringatan:** Selalu sertakan `--env-file deploy/offline.env`. Tanpanya, Compose mengambil `POSTGRES_PASSWORD`, `RS_PUBLIC_URL`, `RS_COOKIE_SECURE`, dan `RS_HTTP_PORT` dari shell atau dari berkas `deploy/.env`, karena entri `environment:` dalam berkas compose menimpa `env_file:`-nya. Basis data kemudian akan dibuat dengan kata sandi `riftscope` dan URL publik akan tetap `http://localhost:8080` (OI-02).

6. Jalankan, tanpa `--build` (host ini tidak dapat membangun image): `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml up -d`.
7. Tunggu hingga API menjawab: `curl -fsS http://localhost:8080/api/health` mencetak `{"status":"ok"}`.
8. Jika Anda membiarkan `RS_ADMIN_PASSWORD` kosong: `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml logs api | grep "Seeded admin"`.
9. Pasang proxy TLS Anda di depan port host (P-CFG-03), lalu lanjutkan dengan P-INS-05, P-INS-06, P-LIC-01, dan P-DEF-03.

**Verifikasi:**
- `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml ps` menampilkan `db` sebagai `healthy` serta `api` dan `web` sedang berjalan.
- `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml exec api printenv RS_PUBLIC_URL` mencetak URL Anda, yang menunjukkan bahwa berkas env telah diterapkan.

**Jika gagal:** TS-02 hingga TS-08 (`api` berhenti), TS-12 (basis data).
**Pembatalan / rollback:** `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml down` mempertahankan volume. Menambahkan `-v` menghapus `db-data` dan `offline-data` beserta semua datanya.
**Sumber:** `deploy/README.md` (§2–§4), `deploy/docker-compose.offline.yml`, `deploy/offline.env.example`, `deploy/Dockerfile.api`, `api/app/offline/trust.py` (`problem`)

### 4.4 Masuk pertama kali

Cara administrator pertama dibuat: setiap kali kontainer `api` dimulai, kontainer itu menjalankan `python -m app.seed` setelah migrasi. Jika belum ada pengguna dengan peran **Admin**, proses seed membuat satu pengguna dengan email `RS_ADMIN_EMAIL` (diubah ke huruf kecil) dan nama `RS_ADMIN_NAME`. Proses ini menggunakan `RS_ADMIN_PASSWORD` hanya jika panjangnya minimal 12 karakter dan tidak diawali `change-me`. Jika tidak, proses ini membuat kata sandi 24 karakter dan menuliskannya sekali ke log `api` sebagai `Seeded admin <email> with generated password: <password>`. Selama masih ada Admin, start berikutnya mencatat `Admin already present; nothing to seed`, dan mengubah `RS_ADMIN_EMAIL` atau `RS_ADMIN_PASSWORD` tidak berpengaruh apa pun. Administrator pertama tetap dibuat meskipun batas seat dalam lisensi telah tercapai.

#### P-INS-05 Masuk untuk pertama kali

**Siapa:** administrator pertama.
**Kapan:** segera setelah instalasi.
**Sebelum memulai:** URL (`RS_PUBLIC_URL`), nilai `RS_ADMIN_EMAIL`, dan kata sandinya: kata sandi yang Anda tetapkan, kata sandi yang dibuat dari log `api` (`docker compose logs api | grep "Seeded admin"`), atau `SERVICE_PASSWORD_ADMIN` di Coolify.

**Langkah:**

1. Buka `<base-url>`. Pada **Sign in to RiftScope**, isi **Work email** dan **Password**, lalu pilih **Sign in**.
2. Buka **Account menu** (di bagian bawah navigasi) dan pilih **Change password**. Isi **Current password**, **New password** (minimal 12 karakter), dan **New password again**, lalu pilih **Change password**.
3. Hapus kata sandi awal dari konfigurasi: tetapkan `RS_ADMIN_PASSWORD=` (kosong) di `.env` atau `deploy/offline.env` lalu terapkan (P-CFG-01).
4. Tambahkan administrator kedua yang bernama (P-USR-01). Tidak ada reset kata sandi administrator (OI-08), jadi Admin kedua adalah jalur pemulihan Anda.

**Verifikasi:** **Govern → Users** mencantumkan akun Anda sebagai **Admin**; **Govern → Audit log** menampilkan `auth.login` dan `user.password_change` untuk email Anda.
**Jika gagal:** TS-13 (tidak ada kata sandi admin yang dapat dipakai), TS-14 (masuk ditolak).
**Pembatalan / rollback:** tidak berlaku.
**Sumber:** `api/app/seed.py`, `api/app/security.py` (`MIN_PASSWORD_LENGTH`), `api/Dockerfile`, `deploy/Dockerfile.api`, `web/src/features/auth/LoginPage.tsx`, `web/src/features/account/ChangePasswordDialog.tsx`, `web/src/components/layout/AppShell.tsx`

### 4.5 Pemeriksaan pascainstalasi

#### P-INS-06 Memeriksa instalasi baru

**Siapa:** administrator host dan Admin RiftScope.
**Kapan:** setelah P-INS-01, P-INS-02, atau P-INS-04, dan setelah setiap pemutakhiran.
**Sebelum memulai:** Anda sudah masuk sebagai Admin. Perintah di bawah menggunakan bentuk `compose.yaml` root; pada jalur air-gapped, tambahkan `--env-file deploy/offline.env -f deploy/docker-compose.offline.yml` setelah `docker compose`.

**Langkah:**

| # | Pemeriksaan | Cara | Yang diharapkan |
|---|---|---|---|
| 1 | Kontainer | `docker compose ps` | `db` sehat (healthy); `api`, `web` (serta `worker`, `mobsf` pada berkas root) berjalan |
| 2 | Kesehatan melalui TLS | `curl -fsS <base-url>/api/health` | `{"status":"ok"}` |
| 3 | Mode produksi | `docker compose exec api printenv RS_ENV` | `production` |
| 4 | Cookie aman | `docker compose exec api python -c "from app.config import get_settings; print(get_settings().secure_cookies)"` | `True` |
| 5 | Pengeksekusi pemindaian | **Assess → Scans**, panel status di atas daftar; pada berkas root juga `docker compose logs worker \| grep "scan worker 'worker' started"` | Pengeksekusi ditampilkan sebagai **reporting** (embedded: **API (built in)**) |
| 6 | Kunci vendor | **System → Licensing & Offline**, panel **Vendor signing key** | ID kunci dengan "Built into this build. Configuration cannot replace it." atau "From RS_VENDOR_PUBLIC_KEY.", tanpa peringatan tentang kunci **development**, dan ID kunci yang dinyatakan vendor Anda |
| 7 | ID instalasi | Halaman yang sama, panel **This installation** | **Installation ID** `rsi_` diikuti 32 digit heksadesimal. Catatlah: lisensi yang terikat menyebutkannya. |
| 8 | Analisis mendalam APK | **System → Scan configuration**, tab **APK rules**, panel **Deep analysis** | **MobSF** dan **Decompile** menampilkan **ready** jika telah dikonfigurasi (MobSF hanya pada berkas root, kecuali Anda menambahkannya) |
| 9 | Log audit | **Govern → Audit log** | **Chain intact** |
| 10 | Edisi | **System → Licensing & Offline** | **Unlicensed** (Community) hingga Anda memasang lisensi (P-LIC-01) |
| 11 | Cadangan awal | P-OPS-03 | Dump basis data dan arsip konten |

**Verifikasi:** setiap baris menunjukkan hasil yang diharapkan.
**Jika gagal:** baris 3: §2.4 dan HC-01; baris 4: §5.3; baris 5: TS-33; baris 6: TS-05, TS-06; baris 8: TS-35, TS-36; baris 9: TS-43.
**Pembatalan / rollback:** tidak berlaku.
**Sumber:** `api/app/routers/health.py`, `api/app/config.py` (`secure_cookies`), `api/app/worker.py`, `web/src/features/scans/ScanMonitorPanel.tsx`, `web/src/features/system/OfflinePage.tsx`, `web/src/features/apk/ApkEnginesPanel.tsx`, `web/src/features/audit/AuditPage.tsx`

## 5. Konfigurasi

### 5.1 Cara kerja konfigurasi

RiftScope membaca pengaturannya sekali, saat suatu proses dimulai, dari variabel lingkungan. Setiap pengaturan adalah sebuah field dari kelas `Settings` di `api/app/config.py`; nama variabelnya adalah `RS_` diikuti nama field dalam huruf besar (`secret_key` → `RS_SECRET_KEY`). Terdapat 77 pengaturan dan tidak ada alias.

- **Urutan prioritas:** lingkungan proses, lalu berkas `.env` di direktori kerja proses (`/app/.env` di dalam kontainer; image yang dibangun dari checkout yang bersih tidak memilikinya, HC-20), lalu nilai bawaan di kode.
- **Penguraian:** nama tidak peka huruf besar-kecil. Boolean menerima `true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`. Daftar dan map ditulis dalam JSON: `RS_CORS_ORIGINS='["https://riftscope.example.org"]'`, `RS_AI_MINUTES_SAVED='{"triage": 6}'`. `RS_COOKIE_SECURE` yang kosong berarti "tidak ditetapkan". Nilai di luar rentang yang diizinkan menghentikan proses saat start-up (TS-11).
- **Menerapkan perubahan:** pengaturan dibaca sekali per proses, sehingga perubahan baru berlaku ketika proses dimulai lagi. Variabel lingkungan yang diubah baru sampai ke kontainer ketika Compose membuat ulang kontainer tersebut (`docker compose up -d`, P-CFG-01); `docker compose restart` tetap memakai nilai lama.
- **Pengaman start-up:** API menolak dimulai pada kombinasi yang tidak aman (TS-02 hingga TS-08, dan TS-09 ketika API sendiri yang mengeksekusi pemindaian), demikian pula worker (proses latar) (TS-02 hingga TS-04, TS-09, TS-10).

**Apa yang sampai ke kontainer.** Berkas compose hanya meneruskan ke kontainer variabel yang disebutkannya. Nilai di `.env` root yang tidak disebutkan `compose.yaml` tidak berpengaruh (OI-06).

| Berkas compose dan layanan | Variabel `RS_` yang diteruskannya (setiap pengaturan lain tetap memakai nilai bawaannya) |
|---|---|
| `compose.yaml`, `api` | `RS_ADMIN_EMAIL`, `RS_ADMIN_PASSWORD`, `RS_APK_DECOMPILE`, `RS_APK_MAX_MB`, `RS_APK_REVIEW_HOSTED`, `RS_COOKIE_SECURE`, `RS_CORS_ORIGINS`¹, `RS_DATABASE_URL`¹, `RS_ENV`, `RS_MOBSF_API_KEY`, `RS_MOBSF_TIMEOUT_SECONDS`, `RS_MOBSF_URL`, `RS_NOTIFY_ALLOW_HTTP`, `RS_NOTIFY_ALLOW_PRIVATE`, `RS_OFFLINE_DATA_DIR`², `RS_OIDC_AUTO_PROVISION`, `RS_OIDC_CLIENT_ID`, `RS_OIDC_CLIENT_SECRET`, `RS_OIDC_DEFAULT_ROLE`, `RS_OIDC_ISSUER`, `RS_OIDC_PROVIDER_NAME`, `RS_PASSWORD_LOGIN_ENABLED`, `RS_PUBLIC_URL`, `RS_SCAN_WORKER`², `RS_SECRET_KEY`, `RS_SMTP_FROM`, `RS_SMTP_HOST`, `RS_SMTP_PASSWORD`, `RS_SMTP_PORT`, `RS_SMTP_STARTTLS`, `RS_SMTP_USER`, `RS_TRUST_DEV_VENDOR_KEY`, `RS_UPDATE_SERVER_URL`, `RS_VENDOR_PUBLIC_KEY` |
| `compose.yaml`, `worker` | `RS_APK_DECOMPILE`, `RS_APK_REVIEW_HOSTED`, `RS_DATABASE_URL`¹, `RS_ENV`, `RS_MOBSF_API_KEY`, `RS_MOBSF_TIMEOUT_SECONDS`, `RS_MOBSF_URL`, `RS_OFFLINE_DATA_DIR`², `RS_PUBLIC_URL`, `RS_SCAN_WORKER`², `RS_SCAN_WORKER_ID`, `RS_SECRET_KEY`, `RS_TRUST_DEV_VENDOR_KEY`, `RS_UPDATE_SERVER_URL`, `RS_VENDOR_PUBLIC_KEY` |
| `deploy/docker-compose.coolify.yml`, `api` | `RS_ADMIN_EMAIL`, `RS_ADMIN_PASSWORD`¹, `RS_AI_ENABLED`², `RS_AI_MODE`, `RS_APK_MAX_MB`, `RS_APK_REVIEW_HOSTED`, `RS_COOKIE_SECURE`², `RS_CORS_ORIGINS`¹, `RS_DATABASE_URL`¹, `RS_ENV`², `RS_MOBSF_API_KEY`, `RS_MOBSF_URL`, `RS_OFFLINE_DATA_DIR`², `RS_PUBLIC_URL`¹, `RS_SECRET_KEY`¹, `RS_UPDATE_SERVER_URL`, `RS_VENDOR_PUBLIC_KEY` |
| `deploy/docker-compose.offline.yml`, `api` | Setiap variabel di `deploy/offline.env` (`env_file`), kecuali variabel berikut, yang ditetapkan sendiri oleh berkas tersebut: `RS_AIR_GAPPED`², `RS_COOKIE_SECURE`, `RS_CORS_ORIGINS`¹, `RS_DATABASE_URL`¹, `RS_ENV`², `RS_OFFLINE_DATA_DIR`², `RS_PUBLIC_URL` |

¹ Disusun oleh berkas compose dari nilai lain (kata sandi basis data, URL publik, atau nilai yang dibuat Coolify). ² Ditetapkan tetap oleh berkas compose: `RS_SCAN_WORKER=external` (root), `RS_OFFLINE_DATA_DIR=/data/offline` (semua), `RS_ENV=production` (Coolify, air-gapped), `RS_COOKIE_SECURE=true` dan `RS_AI_ENABLED=true` (Coolify), `RS_AIR_GAPPED=true` (air-gapped).

Untuk menetapkan variabel lain apa pun pada berkas root, gunakan P-CFG-02. Di Coolify, tambahkan variabel tersebut ke berkas compose (P-INS-02, langkah 3).

#### P-CFG-01 Mengubah pengaturan

**Siapa:** administrator host.
**Kapan:** setiap kali Anda mengubah nilai di §5.2.
**Sebelum memulai:** periksa pada tabel di atas bahwa variabel tersebut sampai ke kontainer yang menggunakannya. Cadangkan berkas env terlebih dahulu.

**Langkah:**

1. Sunting nilainya: berkas root, di `.env` (atau di `compose.site.yaml` untuk variabel yang tidak diteruskan `compose.yaml`); air-gapped, di `deploy/offline.env`; Coolify, di variabel lingkungan resource tersebut.
2. Terapkan. Root: `docker compose up -d`. Air-gapped: `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml up -d`. Coolify: terapkan ulang resource tersebut. Compose hanya membuat ulang kontainer yang konfigurasinya berubah.

**Verifikasi:** `docker compose exec api printenv <VARIABLE>` (atau `worker`) mencetak nilai baru, dan `docker compose ps` menampilkan kontainer sedang berjalan.
**Jika gagal:** jika kontainer berhenti, baca `docker compose logs api` dan lihat TS-02 hingga TS-12.
**Pembatalan / rollback:** pulihkan nilai sebelumnya dan terapkan lagi.
**Sumber:** `api/app/config.py` (`Settings`, `get_settings`), `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`

#### P-CFG-02 Menambahkan pengaturan situs ke instalasi Compose

**Siapa:** administrator host.
**Kapan:** saat instalasi (P-INS-01, langkah 6), atau ketika Anda memerlukan variabel yang tidak diteruskan `compose.yaml`.
**Sebelum memulai:** instalasi `compose.yaml` root yang sudah berjalan atau sedang dipasang. Tentukan di mana proxy TLS Anda berjalan: di host ini (ikat `web` ke `127.0.0.1`) atau di tempat lain (ikat ke semua antarmuka dan batasi dengan firewall host).

**Langkah:**

1. Buat `compose.site.yaml` di samping `compose.yaml`, misalnya:

   ```yaml
   # Pengaturan situs untuk instalasi ini. Simpan berkas ini bersama cadangan .env Anda.
   services:
     db:
       restart: unless-stopped
     api:
       restart: unless-stopped
       environment:
         RS_SESSION_TTL_MINUTES: "240"
     worker:
       environment:
         RS_SCAN_POLL_SECONDS: "2"
     web:
       restart: unless-stopped
       ports:
         - "127.0.0.1:8080:80"
   ```

   Beri tanda kutip pada setiap nilai. Tambahkan variabel ke `worker` dan juga ke `api` jika keduanya menggunakannya (misalnya pengaturan AI, yang dipakai worker untuk tinjauan APK).
2. Tambahkan baris berikut ke `.env`, agar setiap perintah `docker compose` menggunakan kedua berkas (Docker Compose membaca `COMPOSE_FILE` dari berkas `.env` di direktori kerja; OI-23): `COMPOSE_FILE=compose.yaml:compose.site.yaml`. Hal ini membuat `docker-compose.override.yml` tidak lagi dimuat; berkas itu hanya memublikasikan `web` di port 8080 pada semua antarmuka dan `db` di `127.0.0.1:5432`, jadi pertahankan entri `ports` untuk `web` di berkas Anda.
3. Periksa hasilnya: `docker compose config --quiet` tidak mencetak apa pun jika berkasnya valid.
4. Terapkan: `docker compose up -d`.

**Verifikasi:** `docker compose ps` menampilkan pengikatan port yang Anda pilih untuk `web`; `docker compose exec api printenv RS_SESSION_TTL_MINUTES` mencetak `240`.
**Jika gagal:** `docker compose config` mencetak galatnya beserta berkas dan barisnya.
**Pembatalan / rollback:** hapus baris `COMPOSE_FILE` (dan berkasnya), lalu `docker compose up -d`.
**Sumber:** `compose.yaml`, `docker-compose.override.yml`, `.gitignore`

### 5.2 Referensi konfigurasi

Nilai bawaan persis seperti di `api/app/config.py`. Jika berkas compose atau image menetapkan nilai yang berbeda, kolom Nilai bawaan menyebutkannya. "Ditetapkan oleh compose" berarti setiap berkas compose yang dikirimkan menyediakan nilai tersebut. Rentang nilai ditegakkan saat start-up (TS-11).

#### 5.2.1 Inti dan basis data

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_ENV` | `development` (`compose.yaml` root: `${RS_ENV:-development}`; berkas Coolify dan air-gapped, serta image `deploy/Dockerfile.api`: `production`) | String. `development`, `dev`, `local`, `test`, `testing`, `ci` (huruf besar atau kecil) memilih mode pengembangan; nilai lain apa pun memilih mode produksi | Ya: nilai produksi seperti `production` | Memilih pengaman start-up (§2.4) | Salah ketik tetap mendapat pengaman produksi, bukan tanpa pengaman. Jangan pernah menjalankan produksi dalam mode pengembangan (HC-01). |
| `RS_DATABASE_URL` | `postgresql+psycopg://riftscope:riftscope@localhost:5432/riftscope` (ditetapkan oleh compose dari kata sandi basis data) | URL SQLAlchemy dengan driver `postgresql+psycopg` | Ditetapkan oleh compose | Basis data untuk migrasi, API, dan worker | Memuat kata sandi basis data; gunakan kata sandi heksadesimal agar tidak memerlukan escape dalam URL. |

#### 5.2.2 Sesi, cookie, dan URL publik

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_SECRET_KEY` | `dev-insecure-change-me` | String. Tidak boleh diawali `change-me`; di produksi minimal 32 karakter dan tidak diawali `dev-` | Ya | Menandatangani token sesi (HS256) dan cookie status OIDC; kunci yang mengenkripsi rahasia tersimpan diturunkan darinya (HKDF-SHA256, Fernet) | Siapa pun yang mengetahuinya dapat masuk sebagai siapa saja. Buat dengan `openssl rand -hex 32`, simpan terpisah dari cadangan; mengubahnya mengakhiri sesi dan membuat rahasia tersimpan tidak terbaca (P-KEY-01). |
| `RS_SESSION_COOKIE` | `rs_session` | String (nama cookie) | Tidak | Nama cookie sesi | — |
| `RS_SESSION_TTL_MINUTES` | `480` (dihitung sebagai `60 * 8`) | Bilangan bulat | Tidak | Masa berlaku sesi: max-age cookie dan kedaluwarsa token | Nilai yang lebih pendek membatasi pemakaian cookie yang dicuri. |
| `RS_COOKIE_SECURE` | Tidak ditetapkan: setelah dimuat, dihitung `true` jika `RS_PUBLIC_URL` diawali `https://`, selain itu `false` | Boolean, atau kosong untuk "tidak ditetapkan" | Tidak: biarkan kosong di belakang https | Menandai cookie sesi dan cookie OIDC sebagai `Secure` | Jangan pernah menetapkan `false` di belakang https (HC-08). |
| `RS_PUBLIC_URL` | `http://localhost:5173` (berkas root dan air-gapped: `http://localhost:8080` jika tidak ditetapkan; berkas Coolify: `SERVICE_URL_WEB`) | URL, tanpa garis miring di akhir | Ya: URL https yang dibuka pengguna | Dasar URI pengalihan OIDC, tautan dalam notifikasi dan pelacak isu, serta nilai bawaan cookie `Secure`; berkas compose juga menyusun `RS_CORS_ORIGINS` darinya | Wajib `https://` di produksi. |
| `RS_CORS_ORIGINS` | `["http://localhost:5173"]` (ditetapkan oleh compose menjadi `["<RS_PUBLIC_URL>"]`) | Daftar origin dalam JSON | Ditetapkan oleh compose | Origin yang diizinkan memanggil API lintas origin dengan kredensial. Server web yang disertakan bersifat same-origin, sehingga ini hanya berarti untuk UI yang di-host di tempat lain | Kredensial diizinkan untuk origin yang tercantum: jangan pernah menambahkan origin yang tidak Anda kendalikan. |

#### 5.2.3 Administrator pertama

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_ADMIN_EMAIL` | `admin@riftscope.local` | Alamat email (diubah ke huruf kecil) | Disarankan saat start pertama | Email administrator yang dibuat ketika belum ada Admin | Gunakan alamat yang bernama dan dipantau. |
| `RS_ADMIN_PASSWORD` | Tidak ditetapkan | String; dipakai hanya jika minimal 12 karakter dan tidak diawali `change-me` | Tidak | Kata sandi awal administrator yang dibuat; kosong atau tidak dapat dipakai: kata sandi yang dibuat sistem dicetak sekali di log `api` | Teks biasa di berkas env: kosongkan setelah masuk pertama kali (P-INS-05). |
| `RS_ADMIN_NAME` | `Administrator` | String | Tidak | Nama tampilan administrator yang dibuat | — |

#### 5.2.4 Masuk dan penguncian akun

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_PASSWORD_LOGIN_ENABLED` | `true` | Boolean | Tidak | `false` menolak masuk dengan email dan kata sandi (`Password login is disabled`); SSO dan token API tetap berfungsi | Matikan hanya setelah SSO berfungsi untuk setidaknya dua administrator (P-CFG-05). |
| `RS_MAX_FAILED_LOGINS` | `10` | Bilangan bulat | Tidak | Jumlah kegagalan masuk, dan kata sandi saat ini yang salah di **Change password**, yang mengunci akun | Nilai yang lebih rendah memperlambat penebakan, tetapi memudahkan orang lain mengunci akun seseorang. |
| `RS_LOCKOUT_MINUTES` | `15` | Bilangan bulat | Tidak | Lama penguncian berlangsung | Tidak ada pembukaan kunci manual (OI-08). |

#### 5.2.5 Single sign-on (OIDC)

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_OIDC_ISSUER` | Tidak ditetapkan | URL issuer | Tidak | Discovery di `<issuer>/.well-known/openid-configuration`. SSO aktif hanya ketika issuer, ID klien, dan rahasia klien semuanya ditetapkan | Gunakan issuer `https://`. |
| `RS_OIDC_CLIENT_ID` | Tidak ditetapkan | String | Tidak | ID klien yang terdaftar di penyedia identitas | — |
| `RS_OIDC_CLIENT_SECRET` | Tidak ditetapkan | String | Tidak | Rahasia klien | Rahasia. Tidak diteruskan oleh berkas Coolify (OI-04). |
| `RS_OIDC_PROVIDER_NAME` | `SSO` | String | Tidak | Teks tombol **Continue with <name>** | — |
| `RS_OIDC_SCOPES` | `openid email profile` | Scope yang dipisahkan spasi | Tidak | Scope yang diminta dalam alur authorization code dengan PKCE (`S256`) | Klaim `email` diperlukan untuk menautkan atau membuat akun. |
| `RS_OIDC_AUTO_PROVISION` | `false` | Boolean | Tidak | `true` membuat pengguna SSO yang belum dikenal pada saat ia pertama kali masuk; memerlukan fitur Professional `sso.provisioning`, serta seat jika perannya memakai seat | Biarkan nonaktif kecuali setiap pengguna penyedia identitas boleh masuk ke RiftScope. |
| `RS_OIDC_DEFAULT_ROLE` | `Developer` | `Admin`, `Lead`, `Tester`, `Developer`; `ClientViewer` membuat pembuatan akun ditolak | Tidak | Peran yang diberikan kepada pengguna yang dibuat otomatis. Tidak diperiksa saat start-up: nilai yang tidak valid menggagalkan proses masuk pertama yang membuat akun (TS-18, OI-20) | Jangan pernah `Admin`. |

#### 5.2.6 Lisensi, definisi, dan operasi luring

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_VENDOR_PUBLIC_KEY` | Kosong | Satu atau beberapa (hingga 8) blok PEM kunci publik Ed25519, dengan jeda barisnya | Ya, kecuali image memiliki kunci di bawah `api/vendor-keys/` | Kunci vendor tepercaya untuk lisensi dan bundel, dipakai hanya ketika tidak ada kunci yang tertanam. Tanpa kunci apa pun, tidak ada yang dapat diverifikasi dan RiftScope berjalan sebagai Community | Nilai tanpa blok PEM yang valid menghentikan API (TS-05); kunci pengembangan menghentikannya di produksi (TS-06). Peroleh kunci melalui kanal tepercaya. |
| `RS_TRUST_DEV_VENDOR_KEY` | `false` | Boolean | Harus tetap `false` | Memercayai kunci pengembangan dari `deploy/dev-keys`, hanya dalam mode pengembangan (salah satu dari enam nilai pengembangan `RS_ENV`, OI-19) dan tidak pernah berdampingan dengan kunci yang tertanam | Separuh privatnya ada di repositori: siapa pun dapat menandatangani lisensi dengannya. Produksi menolak start jika nilainya `true`. |
| `RS_UPDATE_SERVER_URL` | Tidak ditetapkan | URL `https://`; `http://` hanya diterima dalam pengembangan | Tidak | Update Server milik vendor, untuk **Activate online**, **Check for updates**, dan pembaruan otomatis. Diabaikan ketika `RS_AIR_GAPPED` bernilai `true` | Skema lain menghentikan API (TS-07). Permintaan membawa lisensi, ID instalasi, versi RiftScope, rilis definisi yang terpasang, dan hasil pemeriksaan pembaruan; tidak pernah target, pemindaian, temuan, atau pengguna. |
| `RS_OFFLINE_DATA_DIR` | `offline-data` (relatif terhadap direktori kerja `/app`; ditetapkan oleh compose menjadi `/data/offline`) | Path | Ditetapkan oleh compose | Tempat konten bundel yang telah diverifikasi, paket definisi, template Nuclei yang diunggah, dan APK yang tertunda ditulis; `api` dan `worker` harus memakainya bersama | Cadangkan (P-OPS-03). |
| `RS_AIR_GAPPED` | `false` (image `deploy/Dockerfile.api`: `true`, diwarisi oleh Coolify; berkas air-gapped: `true`) | Boolean | Tidak | Ditampilkan di UI; tidak ada panggilan ke Update Server apa pun isi `RS_UPDATE_SERVER_URL`; mode pembaruan dipaksa menjadi **Off**; AI yang di-host ditolak | — |

#### 5.2.7 Mesin pemindaian

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_NUCLEI_TEMPLATES_DIR` | Kosong | Path di dalam kontainer | Tidak | Direktori template Nuclei yang dipasang (mount). Direktori ini diutamakan di atas template yang diunggah dan di atas paket `nuclei-templates` milik vendor. Tidak ada berkas compose yang memasangnya: Anda yang menambahkan volumenya | Pasang dalam mode hanya-baca. |
| `RS_ZAP_PATH` | `zap.sh` | Nama perintah di `PATH`, atau path lengkap | Tidak | Peluncur ZAP, dijalankan sekali per pemindaian yang menyertakan ZAP | — |
| `RS_ZAP_MEMORY_MB` | `1024` | Bilangan bulat, 256–16384 | Tidak | Heap JVM untuk setiap ZAP yang berjalan | Sediakan memori sebesar ini untuk setiap pemindaian ZAP yang berjalan bersamaan. |

#### 5.2.8 Eksekusi pemindaian

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_SCAN_WORKER` | `embedded` (`compose.yaml` root: `external`) | `embedded` atau `external` | Tidak | `embedded`: proses API mengeksekusi pemindaian yang telah disetujui dan analisis mendalam APK. `external`: API hanya memasukkannya ke antrean dan proses `python -m app.worker` yang mengeksekusinya | Dengan `external` dan tanpa worker yang berjalan, pemindaian tetap berada di antrean (TS-33). |
| `RS_SCAN_WORKER_ID` | Kosong: worker kemudian memakai `worker`; API embedded selalu memakai `api` dan mengabaikan pengaturan ini (`worker` root: `${RS_SCAN_WORKER_ID:-worker}`) | String, paling banyak 64 karakter | Tidak | Nama yang dipakai worker untuk mengklaim pemindaian; berikan nama sendiri kepada setiap worker. `deploy/README.md` menyebut nilai bawaannya `worker` (OI-11) | Worker kedua yang aktif dengan ID yang sama menolak start (TS-10). |
| `RS_SCAN_POLL_SECONDS` | `2.0` | Angka, 0,2–60 | Tidak | Seberapa sering pengeksekusi membaca antrean, permintaan penghentian, dan kill switch (penghenti darurat): penundaan terburuk sebelum **Stop** atau kill switch mencapai pemindaian milik worker | Pertahankan tetap rendah. |
| `RS_SCHEDULE_TICK_SECONDS` | `30.0` | Angka, 1–3600 | Tidak | Seberapa sering jadwal pemindaian yang jatuh tempo dan pemeriksaan definisi otomatis yang jatuh tempo dicari | — |
| `RS_SCAN_SIGNAL_GRACE_SECONDS` | `60.0`. Nilai efektif: yang lebih besar antara nilai ini dan 5 × `RS_SCAN_POLL_SECONDS`, kecuali nilainya `0` | Angka, 0–3600; `0` menonaktifkannya | Tidak | Jika pengeksekusi tidak membaca basis data selama jangka waktu ini, pengeksekusi mengakhiri sendiri pemindaian yang sedang dijalankannya dan menyimpan apa yang telah ditemukan | Harus tetap di bawah `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`; `0` dengan `external` menolak start (TS-09). |
| `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS` | `180.0` | Angka, 30–86400 | Tidak | Pengeksekusi yang diam selama ini dianggap hilang; pemindaiannya ditutup sebagai terputus (interrupted) dan slotnya dibebaskan | — |
| `RS_SCAN_SHUTDOWN_GRACE_SECONDS` | `20.0` | Angka, 0–600 | Tidak | Saat berhenti, lama pengeksekusi menunggu pemindaian yang berjalan menyimpan hasilnya | Beri kontainer setidaknya waktu sebesar ini untuk berhenti (`worker` root memiliki `stop_grace_period: 30s`). |
| `RS_SCAN_APPROVAL_MAX_AGE_HOURS` | `24.0` | Angka, 0–8760; `0` = tanpa batas | Tidak | Pemindaian yang telah disetujui tetapi menunggu slot lebih lama dari ini diblokir karena disetujui terlalu lama sebelumnya, dan harus direncanakan serta disetujui lagi | Menjaga agar persetujuan tetap mutakhir. |
| `RS_SCHEDULE_MISFIRE_GRACE_HOURS` | `6.0` | Angka, 0–168; `0` = tetap dimulai seterlambat apa pun | Tidak | Jalannya jadwal yang terlambat lebih dari ini dicatat sebagai terlewat; jadwal dengan interval yang lebih pendek memakai intervalnya | — |

#### 5.2.9 Analisis statis APK

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_APK_MAX_MB` | `200` | Bilangan bulat, 1–500 | Tidak | APK terbesar yang diterima. nginx yang disertakan membatasi unggahan berkas utuh hingga 512 MB | — |
| `RS_APK_ANALYSIS_SECONDS` | `120.0` | Angka, 5–280 | Tidak | Anggaran waktu untuk pemeriksaan bawaan selama permintaan unggahan; pemeriksaan yang belum selesai dilaporkan tidak lengkap. Tidak diteruskan oleh `compose.yaml` (OI-06) | — |

#### 5.2.10 Analisis mendalam APK

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_MOBSF_URL` | Kosong: tahap MobSF nonaktif (`compose.yaml` root: `http://mobsf:8000`) | URL `http://` atau `https://` | Tidak | Alamat REST API MobSF | MobSF tidak berada di belakang proxy ruang lingkup: tempatkan di jaringan internal (HC-05). |
| `RS_MOBSF_API_KEY` | Kosong (`compose.yaml` root menolak start tanpanya) | String | Diwajibkan oleh `compose.yaml` root | Kunci REST API MobSF; nilai yang sama diberikan ke kontainer `mobsf` sebagai `MOBSF_API_KEY` | Rahasia. Buat dengan `openssl rand -hex 32`. |
| `RS_MOBSF_TIMEOUT_SECONDS` | `1800` | Bilangan bulat, 60–14400 | Tidak | Satu pemindaian MobSF, dari unggahan hingga laporan | — |
| `RS_MOBSF_KEEP_SCANS` | `false` | Boolean | Tidak | `true` membiarkan setiap pemindaian tetap ada di MobSF alih-alih menghapusnya setelah laporan dibaca | Menyimpan salinan aplikasi yang diunggah di MobSF. |
| `RS_APK_DECOMPILE` | `true` | Boolean | Tidak | Menjalankan jadx dan apktool jika keduanya terpasang | — |
| `RS_JADX_PATH` | `jadx` | Nama perintah atau path | Tidak | Perintah jadx | — |
| `RS_APKTOOL_PATH` | `apktool` | Nama perintah atau path | Tidak | Perintah apktool | — |
| `RS_APK_DECOMPILE_SECONDS` | `900` | Bilangan bulat, 30–7200 | Tidak | Waktu untuk kedua dekompiler bersama-sama | — |
| `RS_APK_DECOMPILE_MEMORY_MB` | `2048` | Bilangan bulat, 256–32768 | Tidak | Heap JVM untuk setiap dekompiler | — |
| `RS_APK_DECOMPILE_DISK_MB` | `4096` | Bilangan bulat, 64–1048576 | Tidak | Jumlah data yang boleh ditulis satu dekompiler ke direktori kerjanya. Tidak diteruskan oleh `compose.yaml` (OI-06) | Membatasi kerusakan akibat arsip yang sengaja dibuat berbahaya. |
| `RS_APK_REVIEW_MAX_FILES` | `40` | Bilangan bulat, 1–400 | Tidak | Berkas hasil dekompilasi yang diserahkan ke tinjauan kode AI | — |
| `RS_APK_REVIEW_FILE_CHARS` | `6000` | Bilangan bulat, 500–40000 | Tidak | Jumlah karakter yang disimpan dari setiap berkas untuk tinjauan | — |
| `RS_APK_REVIEW_HOSTED` | `false` | Boolean | Tidak | Dengan model yang di-host (`RS_AI_MODE=anthropic`), `true` mengirim kode hasil dekompilasi dari setiap unggahan ke model tersebut; dengan proposer bawaan atau model yang di-host sendiri, tinjauan tetap berjalan | Pertahankan `false` kecuali kode hasil dekompilasi boleh keluar dari instalasi (HC-19). |

#### 5.2.11 Bantuan AI

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_AI_ENABLED` | `true` (berkas Coolify: `true`) | Boolean | Tidak | `false` menonaktifkan lapisan AI (mode `disabled`) | — |
| `RS_AI_MODE` | `heuristic` | `heuristic` (proposer deterministik bawaan), `self_hosted` (endpoint yang kompatibel dengan OpenAI), `anthropic` (Claude yang di-host), `disabled` | Tidak | Backend yang membuat usulan. Mode berbasis model memerlukan fitur Professional `ai.models`; tanpanya, proposer bawaan yang menjawab. Nilai yang tidak dikenal menampilkan AI sebagai salah konfigurasi (TS-40) | `anthropic` mengirim prompt ke luar instalasi dan ditolak ketika `RS_AIR_GAPPED=true`. |
| `RS_AI_MODEL` | `claude-opus-5-5` | String | Tidak | ID model yang di-host, atau nama model yang disajikan oleh server yang di-host sendiri | — |
| `RS_AI_BASE_URL` | Tidak ditetapkan | URL, misalnya `http://llm:8000/v1` | Diperlukan untuk `self_hosted` | Endpoint yang di-host sendiri | — |
| `RS_AI_API_KEY` | Tidak ditetapkan | String | Diperlukan untuk `anthropic`; untuk `self_hosted` hanya jika endpoint memerlukannya | Kunci API untuk backend model | Rahasia. |
| `RS_AI_TIMEOUT_S` | `60` | Bilangan bulat (detik) | Tidak | Satu panggilan model, termasuk percobaan ulangnya | — |
| `RS_AI_TOTAL_TIMEOUT_S` | `240` | Bilangan bulat (detik) | Tidak | Satu usulan utuh; dijaga di bawah batas waktu baca proxy sebesar 300 s | — |
| `RS_AI_MAX_EVIDENCE_CHARS` | `6000` | Bilangan bulat | Tidak | Bukti dipotong hingga panjang ini sebelum redaksi | — |
| `RS_AI_REDACT_PII` | `true` | Boolean | Tidak | Meredaksi alamat email dan data pribadi lainnya, selain rahasia, sebelum teks sampai ke model | Pertahankan `true`. |
| `RS_AI_MINUTES_SAVED` | `{}` (setiap agen membawa nilai bawaannya sendiri) | Objek JSON dari jenis agen ke menit; jenisnya `spec`, `planner`, `triage`, `reporter`, `remediation`, `apk_review`, `compliance` | Tidak | Menit kerja yang diwakili oleh satu usulan yang diterima, dipakai untuk perkiraan waktu yang dihemat di AI Console | — |

#### 5.2.12 Notifikasi dan email

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_NOTIFY_ALLOW_HTTP` | `false` | Boolean | Tidak | Mengizinkan URL webhook dan Jira `http://` | Pertahankan `false` di produksi (HC-18). |
| `RS_NOTIFY_ALLOW_PRIVATE` | `false` | Boolean | Tidak | Mengizinkan tujuan webhook dan Jira yang menunjuk ke alamat privat, loopback, link-local, reserved, atau metadata | Melemahkan perlindungan SSRF; aktifkan hanya untuk server chat atau Jira internal. |
| `RS_NOTIFY_TIMEOUT_SECONDS` | `10.0` | Angka (detik) | Tidak | Batas waktu untuk pengiriman webhook, SMTP, dan panggilan pelacak isu | — |
| `RS_SMTP_HOST` | Tidak ditetapkan: email nonaktif | Nama host | Tidak | Relay SMTP untuk kanal email | — |
| `RS_SMTP_PORT` | `587` | Bilangan bulat | Tidak | Port relay; `465` memakai TLS implisit | — |
| `RS_SMTP_USER` | Tidak ditetapkan | String | Tidak | Pengguna login; RiftScope hanya login jika nilai ini ditetapkan | — |
| `RS_SMTP_PASSWORD` | Tidak ditetapkan | String | Tidak | Kata sandi login | Rahasia. |
| `RS_SMTP_FROM` | `RiftScope <riftscope@localhost>` | Alamat | Tidak | Header `From` pada email notifikasi | — |
| `RS_SMTP_STARTTLS` | `true` | Boolean | Tidak | Memakai STARTTLS pada port selain 465; sertifikat relay diverifikasi | Pertahankan `true`. |

#### 5.2.13 Pekerjaan latar dan kapasitas

| Variabel | Nilai bawaan | Tipe / nilai yang diizinkan | Wajib di produksi | Efek | Catatan keamanan |
|---|---|---|---|---|---|
| `RS_BACKGROUND_JOBS` | `true` | Boolean | Tidak | Menjalankan pengirim notifikasi dan penyapuan berkala di proses API ini. Tetapkan `false` di setiap proses API kecuali satu | — |
| `RS_DB_POOL_SIZE` | `10` | Bilangan bulat, 1–500 | Tidak | Koneksi basis data yang dibiarkan terbuka oleh suatu proses | — |
| `RS_DB_MAX_OVERFLOW` | `20` | Bilangan bulat, 0–500 | Tidak | Koneksi tambahan yang boleh dibuka suatu proses saat beban tinggi | — |
| `RS_MAX_CONCURRENT_REQUESTS` | `16` | Bilangan bulat, 1–32; harus lebih kecil daripada `RS_DB_POOL_SIZE` + `RS_DB_MAX_OVERFLOW` | Tidak | Permintaan yang dilayani satu proses API sekaligus; sisanya menunggu giliran | Kombinasi yang salah menghentikan API (TS-08). |
| `RS_REQUEST_QUEUE_SECONDS` | `10.0` | Angka, 0,05–120 | Tidak | Lama permintaan yang menunggu sebelum dijawab `503` dengan `Retry-After` | — |

#### 5.2.14 Variabel yang hanya dipakai oleh berkas compose, image, dan entrypoint

Variabel berikut bukan pengaturan RiftScope: `api/app/config.py` tidak membacanya. Variabel ini bersifat *khusus compose* (compose-only: dibaca Docker Compose atau Coolify untuk interpolasi, atau oleh kontainer lain) atau *khusus image* (image-only: ditetapkan dalam Dockerfile).

| Variabel | Jenis | Digunakan oleh | Nilai bawaan | Efek |
|---|---|---|---|---|
| `RS_DB_PASSWORD` | Khusus compose | `compose.yaml` (`db` dan `RS_DATABASE_URL` milik `api` dan `worker`) | `riftscope` | Kata sandi PostgreSQL, diterapkan saat volume data pertama kali diinisialisasi |
| `POSTGRES_PASSWORD` | Khusus compose | `deploy/docker-compose.offline.yml` (`db` dan `RS_DATABASE_URL`) | `riftscope` | Peran yang sama pada jalur air-gapped; dibaca melalui `--env-file deploy/offline.env` |
| `RS_HTTP_PORT` | Khusus compose | `deploy/docker-compose.offline.yml` (port `web`) | `8080` | Port host layanan web |
| `POSTGRES_DB` | Khusus compose | `deploy/docker-compose.coolify.yml` | `riftscope` | Nama basis data di Coolify |
| `SERVICE_FQDN_WEB_80` | Khusus compose (Coolify) | Layanan `web` di `compose.yaml` dan di berkas Coolify | `/` | Memberi tahu Coolify untuk mengekspos port kontainer 80 dengan domain dan TLS |
| `SERVICE_URL_WEB` | Khusus compose (Coolify, dibuat otomatis) | `api` di berkas Coolify; cadangan untuk `RS_PUBLIC_URL` di `compose.yaml` | — | URL publik `web`, dipakai untuk `RS_PUBLIC_URL` dan `RS_CORS_ORIGINS` |
| `SERVICE_PASSWORD_64_SECRETKEY` | Khusus compose (Coolify, dibuat otomatis) | `api` di berkas Coolify | — | Menjadi `RS_SECRET_KEY` |
| `SERVICE_USER_POSTGRES`, `SERVICE_PASSWORD_POSTGRES` | Khusus compose (Coolify, dibuat otomatis) | `db` dan `api` di berkas Coolify | — | Pengguna dan kata sandi basis data |
| `SERVICE_PASSWORD_ADMIN` | Khusus compose (Coolify, dibuat otomatis) | `api` di berkas Coolify | — | Menjadi `RS_ADMIN_PASSWORD` |
| `MOBSF_API_KEY` | Khusus compose | Kontainer `mobsf` di `compose.yaml` | Dari `RS_MOBSF_API_KEY` | Kunci REST API milik MobSF sendiri |
| `MOBSF_DOMAIN_MALWARE_SCAN` | Khusus compose | Kontainer `mobsf` di `compose.yaml` | `"0"` | Mencegah MobSF mencari domain yang disebutkan suatu aplikasi |
| `COMPOSE_FILE` | Khusus compose (`.env` Anda, P-CFG-02) | Docker Compose | Tidak ditetapkan | Berkas compose yang dipakai setiap perintah |
| `RS_CHROMIUM_PATH` | Khusus image | Kedua image API; dibaca oleh `app/reporting/html_to_pdf.cjs`, bukan oleh `Settings` | `/usr/bin/chromium` | Chromium yang dipakai untuk merender laporan PDF |
| `RS_ENV`, `RS_AIR_GAPPED` | Nilai bawaan image | `deploy/Dockerfile.api` | `production`, `true` | Nilai bawaan kedua pengaturan ini di image tersebut (Coolify mewarisi `RS_AIR_GAPPED=true`) |
| `UV_OFFLINE`, `PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE` | Khusus image | `deploy/Dockerfile.api` (`UV_OFFLINE`, `PYTHONUNBUFFERED`); `api/Dockerfile` (`PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE`) | Masing-masing `1` | Tidak ada unduhan paket saat kontainer dimulai; keluaran log tanpa buffer; tidak ada berkas `.pyc` yang ditulis |
| `NUCLEI_VERSION`, `NUCLEI_SHA256`, `JADX_VERSION`, `APKTOOL_VERSION`, `ZAP_VERSION`, `ZAP_SHA256` | Argumen build | Kedua Dockerfile API | `3.11.1`, checksum yang dipublikasikan, `1.5.1`, `2.11.1`, `2.17.0`, checksum yang dipublikasikan | Versi alat yang diunduh saat build |

`deploy/api-entrypoint.sh` tidak membaca variabel apa pun: skrip ini menyerahkan volume konten kepada pengguna layanan dan melepaskan hak akses root.

**Sumber:** `api/app/config.py` (`Settings`, `secret_key_problem`, `scan_signal_grace_effective`, `scan_executor_problem`, `capacity_problem`, `_secure_cookies_follow_the_url`), `api/app/offline/trust.py`, `api/app/offline/online.py`, `api/app/offline/updates.py` (`report`), `api/app/scanning/dispatch.py` (`owner_id`), `api/app/seed.py`, `api/app/routers/oidc.py`, `api/app/ai/providers/__init__.py` (`current_mode`), `api/app/ai/types.py` (`AgentKind`), `api/app/notify.py` (`send_email`), `api/app/outbound.py`, `compose.yaml`, `deploy/docker-compose.coolify.yml`, `deploy/docker-compose.offline.yml`, `api/Dockerfile`, `deploy/Dockerfile.api`, `deploy/api-entrypoint.sh`, `api/app/reporting/html_to_pdf.cjs`

### 5.3 URL publik, TLS, dan reverse proxy

Kontainer berkomunikasi dengan HTTP biasa. TLS diakhiri di depan `web`: oleh reverse proxy Anda pada jalur root dan air-gapped, dan oleh proxy Coolify pada Coolify.

Apa yang dilakukan nginx yang disertakan (`web`), dan karena itu apa yang harus diizinkan oleh proxy luar Anda:

- **Badan permintaan (request body):** 2 MB untuk panggilan API biasa; 8 MB untuk satu bagian dari berkas yang dikirim per bagian (`/api/uploads/<id>`; aplikasi web mengirim bagian berukuran 4 MB); 20 MB untuk dokumen (Rules of Engagement, surat otorisasi, spesifikasi) dan tempelan massal; 512 MB untuk berkas utuh yang dikirim ke rute APK, template Nuclei, dan bundel. Jika hanya aplikasi web yang mengunggah, 20 MB sudah cukup di proxy luar; klien API yang mengirim berkas utuh memerlukan hingga 512 MB.
- **Batas waktu:** `proxy_read_timeout 300s`, untuk pembuatan laporan dan impor bundel. Beri proxy luar setidaknya 300 detik.
- **Header:** `X-Content-Type-Options`, `X-Frame-Options DENY`, `Referrer-Policy same-origin`, `Content-Security-Policy` yang ketat pada aplikasi web, dan `server_tokens off`. Tidak ada `Strict-Transport-Security`: tetapkan di proxy TLS Anda (HC-23).
- **Alamat klien:** nginx menimpa `X-Real-IP` dengan alamat asal koneksi yang diterimanya, dan API mencatat alamat itu di log audit. Karena itu, di belakang proxy luar (termasuk milik Coolify), log audit menampilkan alamat proxy, bukan alamat pengguna (OI-09).

API tidak membaca `X-Forwarded-Proto`: pengalihan OIDC dan penanda cookie `Secure` mengikuti `RS_PUBLIC_URL`.

#### P-CFG-03 Menempatkan RiftScope di belakang TLS

**Siapa:** administrator host.
**Kapan:** sebelum pengguna masuk, pada jalur root atau air-gapped.
**Sebelum memulai:** nama DNS, sertifikat untuk nama itu, dan reverse proxy di host ini atau di depannya.

**Langkah:**

1. Konfigurasikan proxy untuk meneruskan `https://<riftscope-host>/` ke port host `web` (`http://127.0.0.1:8080/` secara bawaan), dengan meneruskan header `Host` asli, batas badan permintaan setidaknya 20 MB (512 MB untuk unggahan berkas utuh melalui API), dan batas waktu baca setidaknya 300 detik.
2. Tetapkan `RS_PUBLIC_URL=https://<riftscope-host>` (tanpa garis miring di akhir) dan biarkan `RS_COOKIE_SECURE` kosong, lalu terapkan (P-CFG-01).
3. Izinkan hanya proxy yang menjangkau port host: ikat `web` ke `127.0.0.1` (P-CFG-02) atau tambahkan aturan firewall host.

**Verifikasi:** `curl -fsS https://<riftscope-host>/api/health` mencetak `{"status":"ok"}`; pemeriksaan 4 di P-INS-06 mencetak `True`; setelah masuk, developer tools peramban menampilkan cookie `rs_session` sebagai `Secure` dan `HttpOnly`.
**Jika gagal:** TS-19 (keluar sendiri segera setelah masuk), TS-42 (unggahan ditolak dengan 413).
**Pembatalan / rollback:** pulihkan `RS_PUBLIC_URL` sebelumnya dan terapkan.
**Sumber:** `deploy/nginx.conf`, `web/nginx.conf`, `api/app/deps.py` (`client_ip`), `api/app/sessions.py`, `api/app/config.py`, `api/app/routers/oidc.py`, `api/app/staging.py`

### 5.4 Single sign-on (OIDC)

RiftScope mendukung OpenID Connect dengan alur authorization code dan PKCE (`S256`). SSO aktif ketika `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID`, dan `RS_OIDC_CLIENT_SECRET` semuanya ditetapkan; halaman masuk kemudian menampilkan **Continue with <RS_OIDC_PROVIDER_NAME>**.

Bagaimana identitas SSO menjadi pengguna RiftScope:

1. Identitas yang sudah tertaut (issuer dan subject yang sama) masuk sebagai akunnya.
2. Jika tidak, ketika ID token membawa email, penyedia identitas harus menyatakan email itu terverifikasi (`email_verified` bernilai `true`); jika tidak, proses masuk ditolak (`sso_email_unverified`), bahkan dengan pembuatan akun otomatis. RiftScope kemudian menautkan identitas tersebut ke akun yang sudah ada dengan email itu dan mencatat `user.sso_link` di log audit. Akun yang sudah tertaut ke identitas lain ditolak (`sso_account_conflict`).
3. Jika tidak (tidak ada akun dengan email itu, atau token tidak membawa email), pengguna ditolak (`sso_not_provisioned`), kecuali `RS_OIDC_AUTO_PROVISION=true` dan token membawa email: maka pengguna dibuat dengan `RS_OIDC_DEFAULT_ROLE`, yang memerlukan fitur Professional `sso.provisioning` dan, untuk Admin, Lead, atau Tester, seat penguji (tester seat) yang masih kosong (`sso_seat_limit`). Client viewer tidak pernah dibuat dengan cara ini: buat akunnya beserta organisasinya terlebih dahulu.
4. Akun yang dinonaktifkan ditolak (`account_disabled`).

Penguncian akun karena kata sandi tidak memblokir masuk melalui SSO. Status alurnya disimpan dalam cookie bertanda tangan `rs_oidc` selama 10 menit. Berkas Coolify tidak meneruskan variabel OIDC (OI-04).

#### P-CFG-04 Mengonfigurasi single sign-on OIDC

**Siapa:** administrator host bersama administrator penyedia identitas.
**Kapan:** ketika pengguna harus masuk dengan penyedia identitas Anda.
**Sebelum memulai:** `RS_PUBLIC_URL` sudah final dan memakai https; kontainer `api` dapat menjangkau penyedia identitas melalui HTTPS.

**Langkah:**

1. Di penyedia identitas, daftarkan klien web confidential dengan URI pengalihan `https://<riftscope-host>/api/auth/oidc/callback`, izinkan scope `openid email profile`, dan pastikan ID token membawa `email` dan `email_verified` (boolean `true`): RiftScope membaca klaim dari ID token dan tidak memanggil endpoint user-info.
2. Tetapkan `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID`, dan `RS_OIDC_CLIENT_SECRET`; secara opsional `RS_OIDC_PROVIDER_NAME`, `RS_OIDC_AUTO_PROVISION`, dan `RS_OIDC_DEFAULT_ROLE`. `RS_OIDC_SCOPES` tidak diteruskan oleh `compose.yaml`; tetapkan melalui P-CFG-02 jika Anda memerlukan scope lain.
3. Terapkan (P-CFG-01).
4. Kecuali Anda memakai pembuatan akun otomatis, buat dulu akun setiap orang dengan email yang tercatat di penyedia identitas, dan biarkan **Password** kosong untuk akun khusus SSO (P-USR-01).
5. Keluar, pilih **Continue with <name>**, lalu masuk di penyedia identitas.

**Verifikasi:** Anda kembali ke RiftScope dalam keadaan sudah masuk; **Govern → Users** menampilkan lencana `sso` pada akun Anda; log audit menampilkan `user.sso_link` (atau `user.create` untuk pengguna yang dibuat otomatis) dan `auth.login` dengan `"method": "sso"`.
**Jika gagal:** TS-16, TS-17, TS-18.
**Pembatalan / rollback:** kosongkan ketiga variabel dan terapkan. Akun yang tertaut tetap mempertahankan tautannya; akun tanpa kata sandi tidak dapat masuk sampai SSO kembali.
**Sumber:** `api/app/routers/oidc.py` (`resolve_sso_user`, `oidc_login`, `oidc_callback`), `api/app/main.py` (`SessionMiddleware`), `api/app/config.py` (`oidc_enabled`), `web/src/features/auth/LoginPage.tsx`, `compose.yaml`

#### P-CFG-05 Menjadikan SSO satu-satunya cara masuk

**Siapa:** administrator host.
**Kapan:** setelah SSO berfungsi, untuk menjadikan penyedia identitas satu-satunya jalan masuk.
**Sebelum memulai:** setidaknya dua administrator telah masuk melalui SSO (lencana `sso` di **Govern → Users**).

**Langkah:**

> **Peringatan:** Jika SSO kemudian gagal saat masuk dengan kata sandi dinonaktifkan, tidak ada yang dapat masuk melalui aplikasi web sampai seseorang dengan akses host menetapkan kembali `RS_PASSWORD_LOGIN_ENABLED=true` dan menerapkannya.

1. Tetapkan `RS_PASSWORD_LOGIN_ENABLED=false` dan terapkan (P-CFG-01).

**Verifikasi:** halaman masuk hanya menampilkan **Continue with <name>**; percobaan masuk dengan kata sandi dijawab `Password login is disabled`; token API tetap berfungsi.
**Jika gagal:** TS-15.
**Pembatalan / rollback:** tetapkan `RS_PASSWORD_LOGIN_ENABLED=true` dan terapkan.
**Sumber:** `api/app/routers/auth.py` (`login`, `auth_config`), `api/app/api_tokens.py`, `web/src/features/auth/LoginPage.tsx`

### 5.5 Email dan notifikasi

Administrator mengonfigurasi kanal notifikasi di **System → Notifications** (`system:manage`). Membuat, mengubah, dan menguji kanal memerlukan lisensi dengan fitur `notifications` (Standard atau lebih tinggi); kanal yang sudah ada tetap berfungsi ketika lisensi berakhir.

- **Peristiwa:** pemindaian selesai; rencana pemindaian menunggu persetujuan; temuan yang ditutup sebagai sudah diperbaiki terdeteksi lagi; penerimaan risiko akan berakhir dalam 7 hari; penerimaan risiko telah berakhir.
- **Kanal webhook:** `POST` berisi dokumen JSON dengan header `X-RiftScope-Event` dan `X-RiftScope-Delivery`, serta `X-RiftScope-Signature: sha256=<hmac>` jika kanal memiliki **Signing secret**. Pengalihan (redirect) tidak diikuti. URL harus `https://` dan menunjuk ke alamat publik, kecuali dilonggarkan oleh `RS_NOTIFY_ALLOW_HTTP` atau `RS_NOTIFY_ALLOW_PRIVATE`. Perlindungan yang sama berlaku untuk URL dasar Jira.
- **Kanal email:** teks biasa melalui relay di `RS_SMTP_*`, hingga 20 penerima per kanal. Tanpa `RS_SMTP_HOST`, halaman tersebut menyatakan bahwa email belum dikonfigurasi dan pengiriman email gagal.
- **Pengiriman:** hingga 5 percobaan, dengan jeda 30 s, 2 menit, 10 menit, dan 30 menit; galat yang tidak dapat diperbaiki dengan percobaan ulang tidak diulang. Setiap percobaan tercantum di **Recent deliveries** beserta status dan galat terakhirnya.
- **Isi:** ID, judul, jumlah, dan tautan yang disusun dari `RS_PUBLIC_URL`; tidak pernah bukti, kredensial, atau nilai cookie.
- Pengirim berjalan di proses API dengan `RS_BACKGROUND_JOBS=true`. Rahasia penandatanganan webhook disimpan terenkripsi dengan kunci yang diturunkan dari `RS_SECRET_KEY`.

#### P-CFG-06 Mengonfigurasi notifikasi email

**Siapa:** administrator host, lalu Admin RiftScope.
**Kapan:** ketika orang-orang perlu menerima notifikasi email.
**Sebelum memulai:** relay SMTP yang dapat dijangkau kontainer `api`; lisensi dengan `notifications`.

**Langkah:**

1. Tetapkan `RS_SMTP_HOST`, `RS_SMTP_PORT` (`587` dengan STARTTLS, atau `465` untuk TLS implisit), `RS_SMTP_USER` dan `RS_SMTP_PASSWORD` jika relay memerlukan login, `RS_SMTP_FROM`, dan pertahankan `RS_SMTP_STARTTLS=true`. Terapkan (P-CFG-01).
2. Buka **System → Notifications** dan pilih **Add channel**.
3. Pilih **Channel type** **Email**, isi **Name** dan **Recipients** (satu alamat per baris), centang **Events**, lalu pilih **Add channel**.
4. Pada baris kanal tersebut, pilih **Test**.

**Verifikasi:** muncul pemberitahuan "Test message sent to <name>", pesan tersebut tiba, dan **Recent deliveries** mencantumkannya.
**Jika gagal:** TS-37 (email), TS-38 (URL webhook diblokir).
**Pembatalan / rollback:** hapus kanal (tombol **Delete <name>** miliknya, lalu **Delete channel**) dan kosongkan `RS_SMTP_HOST`.
**Sumber:** `api/app/notify.py` (`EVENTS`, `MAX_ATTEMPTS`, `BACKOFF_SECONDS`, `send_email`, `_send_webhook`), `api/app/outbound.py`, `api/app/routers/notifications.py`, `web/src/features/system/NotificationsPage.tsx`, `api/app/entitlements.py`

### 5.6 Bantuan AI

Lapisan AI hanya mengusulkan; seseorang menyetujui, dan mesin deterministik yang bertindak. Lapisan AI tidak pernah mengirim lalu lintas ke target.

| `RS_AI_MODE` | Yang menjawab | Jaringan | Lisensi |
|---|---|---|---|
| `heuristic` (bawaan) | Proposer deterministik bawaan | Tidak ada | Setiap edisi |
| `self_hosted` | Endpoint yang kompatibel dengan OpenAI di `RS_AI_BASE_URL` | Jaringan internal Anda | Professional atau lebih tinggi (`ai.models`) |
| `anthropic` | Claude yang di-host (`RS_AI_MODEL`, `RS_AI_API_KEY`) | Internet; ditolak ketika `RS_AIR_GAPPED=true` | Professional atau lebih tinggi (`ai.models`) |
| `disabled`, atau `RS_AI_ENABLED=false` | Tidak ada | Tidak ada | — |

Tanpa `ai.models`, model yang dikonfigurasi tidak dipakai dan proposer bawaan yang menjawab. Teks diredaksi sebelum dilihat model: rahasia selalu, sedangkan alamat email dan data pribadi lainnya selama `RS_AI_REDACT_PII=true`. Usulan yang diminta di aplikasi web berjalan di proses `api`; tinjauan kode APK berjalan di pengeksekusi pemindaian (`worker` pada berkas root), jadi tetapkan variabel AI pada kedua layanan di sana.

#### P-CFG-07 Menghubungkan model yang di-host sendiri

**Siapa:** administrator host.
**Kapan:** untuk memakai model bahasa internal bagi usulan.
**Sebelum memulai:** lisensi Professional atau Enterprise; endpoint yang kompatibel dengan OpenAI yang dapat dijangkau `api` (dan `worker`, pada berkas root).

**Langkah:**

1. Tambahkan ke `compose.site.yaml`, di bawah `api` dan juga `worker` (P-CFG-02), atau ke `deploy/offline.env` pada jalur air-gapped: `RS_AI_MODE: "self_hosted"`, `RS_AI_BASE_URL: "http://<llm-host>:<port>/v1"`, `RS_AI_MODEL: "<served-model-name>"`, dan `RS_AI_API_KEY` jika endpoint memerlukan kunci.
2. Terapkan (P-CFG-01).
3. Buka **System → AI Console**.

**Verifikasi:** AI Console menampilkan model sebagai `<served-model-name> (self-hosted)` dan tidak ada galat konfigurasi.
**Jika gagal:** TS-40.
**Pembatalan / rollback:** hapus variabel-variabel tersebut dan terapkan; mode kembali ke `heuristic`.
**Sumber:** `api/app/config.py`, `api/app/ai/service.py` (`status`), `api/app/ai/providers/__init__.py` (`current_mode`), `api/app/ai/providers/base.py` (`AiMode`), `api/app/apk/pipeline.py`, `deploy/README.md` (*APK deep analysis*)

### 5.7 Mesin pemindaian dan analisis APK

| Mesin atau tahap | Kebutuhannya | Tempat berjalan | Tanpanya |
|---|---|---|---|
| Pemeriksaan bawaan | Tidak ada | Pengeksekusi pemindaian | — |
| Nuclei | Biner di dalam image, ditambah template: `RS_NUCLEI_TEMPLATES_DIR` yang dipasang, jika tidak ada maka unggahan di **System → Scan configuration → Nuclei templates**, jika tidak ada maka set milik vendor: paket `nuclei-templates` atau template dari bundel v1, mana pun yang bertanggal lebih baru. Fitur lisensi `scan.nuclei` | Pengeksekusi pemindaian | Dilaporkan tidak tersedia; tidak ditawarkan dalam rencana |
| Pemindaian pasif ZAP | `zap.sh` di dalam image dan JRE; fitur lisensi `scan.zap`. Dijalankan untuk satu pemindaian lalu keluar; setiap permintaan melewati proxy ruang lingkup milik pemindaian tersebut | Pengeksekusi pemindaian | Tidak ditawarkan dalam rencana |
| Pemeriksaan APK bawaan | Fitur lisensi `mobile` | Dalam permintaan unggahan (`api`); dua analisis sekaligus per proses API | — |
| Tahap MobSF | Kontainer MobSF, `RS_MOBSF_URL`, `RS_MOBSF_API_KEY` | Pengeksekusi pemindaian | Ditandai **not set up** |
| Tahap dekompilasi | jadx, apktool, dan JRE di dalam image; `RS_APK_DECOMPILE=true` | Pengeksekusi pemindaian; satu analisis mendalam pada satu waktu per pengeksekusi | Ditandai **not set up**; tanpa tinjauan kode |
| Tinjauan kode AI | Tahap dekompilasi dan lapisan AI | Pengeksekusi pemindaian | Ditandai **not set up** |

Pengeksekusi pemindaian adalah `worker` pada berkas root dan `api` pada berkas Coolify dan air-gapped. Dengan worker eksternal, kedua kontainer harus memasang volume konten yang sama. MobSF tidak berada di belakang proxy ruang lingkup; berkas root menempatkannya di jaringan internal `mobsf` dan menetapkan `MOBSF_DOMAIN_MALWARE_SCAN=0` (HC-05). Berkas air-gapped tidak memiliki layanan MobSF (OI-13).

#### P-CFG-08 Memeriksa mesin dan tahap APK yang dapat berjalan

**Siapa:** Admin RiftScope (setiap pengguna dengan `scans:run` dapat membaca hasilnya).
**Kapan:** setelah instalasi, setelah pemutakhiran, dan ketika suatu mesin tidak ditawarkan.
**Sebelum memulai:** Anda sudah masuk.

**Langkah:**

1. Buka **System → Scan configuration**, tab **APK rules**, dan baca panel **Deep analysis**: setiap tahap menampilkan **ready**, **on request**, **not set up**, atau, untuk MobSF, **not reachable** beserta alasannya.
2. Buka tab **Nuclei templates** untuk melihat asal template.
3. Untuk jawaban yang dapat dibaca mesin, panggil `GET /api/system/scan-engines` dan `GET /api/system/apk-engines` (lihat Lampiran B untuk autentikasi).

**Verifikasi:** `scan-engines` menjawab `"available": true` untuk ZAP dan, untuk Nuclei, `binary`, `templates`, dan `available` semuanya true sesuai harapan Anda; `apk-engines` menjawab `"reachable": true` di bawah `mobsf` serta `true` untuk `jadx` dan `apktool`.
**Jika gagal:** TS-35 (MobSF), TS-36 (alat tidak ada di image).
**Pembatalan / rollback:** tidak berlaku.
**Sumber:** `api/app/routers/system.py` (`get_scan_engines`), `api/app/scanning/nuclei.py` (`resolve_templates_dir`, `vendor_templates`, `availability`), `api/app/routers/apk.py` (`get_apk_engines`, `MAX_CONCURRENT`), `api/app/apk/pipeline.py` (`availability`), `web/src/features/apk/ApkEnginesPanel.tsx`, `web/src/features/system/ScanConfigurationPage.tsx`, `deploy/README.md`

### 5.8 Pengaturan kinerja dan kapasitas

Satu proses API menerima paling banyak `RS_MAX_CONCURRENT_REQUESTS` permintaan sekaligus (bawaan 16). Sisanya menunggu hingga `RS_REQUEST_QUEUE_SECONDS` (10 s), lalu dijawab `503` dengan `Retry-After` dan `The server is busy. Try again in a moment.`; `/api/health` tidak pernah menunggu. Batas ini harus lebih kecil daripada `RS_DB_POOL_SIZE` + `RS_DB_MAX_OVERFLOW` (10 + 20 secara bawaan), atau API tidak akan dimulai (TS-08).

Setiap proses memiliki pool sendiri, termasuk worker: dengan nilai bawaan, itu berarti hingga 30 koneksi per proses, sehingga `max_connections` bawaan PostgreSQL sebesar 100 mencukupi worker dan dua proses API. Turunkan ukuran pool atau naikkan `max_connections` sebelum Anda menjalankan lebih banyak proses.

Jumlah pemindaian yang berjalan sekaligus adalah **Max concurrent scans** di **System → Scan configuration → Engine** (1–20, bawaan 2), dibatasi oleh batas `concurrent_scans` dalam lisensi. Satu proses API memakai sekitar satu core CPU; untuk kapasitas lebih besar, jalankan lebih banyak proses API dengan `RS_BACKGROUND_JOBS=false` di semua proses kecuali satu. Berkas compose yang dikirimkan mendefinisikan satu layanan `api` dan tidak memuat tata letak semacam itu (OI-14).

#### P-CFG-09 Menyetel kapasitas permintaan

**Siapa:** administrator host.
**Kapan:** pengguna melihat jawaban `503`, atau Anda menambah proses API.
**Sebelum memulai:** baca §9.8. Catat nilai saat ini.

**Langkah:**

1. Pilih nilai baru yang menjaga `RS_MAX_CONCURRENT_REQUESTS` (paling banyak 32) tetap lebih kecil daripada `RS_DB_POOL_SIZE` + `RS_DB_MAX_OVERFLOW`, dan menjaga jumlahnya di semua proses tetap di bawah `max_connections` PostgreSQL.
2. Tetapkan melalui P-CFG-02 (berkas root) atau `deploy/offline.env`, lalu terapkan (P-CFG-01).

**Verifikasi:** `api` berhasil dimulai (`docker compose ps`), dan `docker compose logs api` tidak menampilkan galat kapasitas.
**Jika gagal:** TS-08, TS-41.
**Pembatalan / rollback:** pulihkan nilai sebelumnya dan terapkan.
**Sumber:** `api/app/admission.py`, `api/app/config.py` (`capacity_problem`), `api/app/db.py`, `api/app/scanning/settings.py`, `api/app/entitlements.py` (`concurrency_cap`), `deploy/README.md` (*Capacity of the API process*), `web/src/features/system/ScanConfigurationPage.tsx`

