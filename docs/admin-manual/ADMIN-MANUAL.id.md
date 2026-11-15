# Panduan Administrator RiftScope (Administrator Manual, RS-AM)

| Kolom | Nilai |
|---|---|
| ID Dokumen | RS-AM |
| Judul | Panduan Administrator RiftScope |
| Produk | RiftScope |
| Build yang didokumentasikan | `AppTerrace/RiftScope` commit `8dd5ece` (2026-11-15) |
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
| Repositori dan commit | `AppTerrace/RiftScope`, commit `8dd5ece` (2026-11-15) |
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
| `api` (setiap tata letak) | Target: uji ulang suatu temuan dan **Test login**, dengan penegakan ruang lingkup yang sama seperti pemindaian; untuk verifikasi kepemilikan, rekaman DNS TXT `_riftscope.<host>` dan berkas `/.well-known/riftscope-challenge.txt` di target | Ketika pengguna memulai uji ulang, memilih **Test login**, atau memeriksa kepemilikan melalui DNS atau well-known (OI-27) |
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
| Verifikasi kepemilikan melalui DNS atau berkas well-known | `api` | DNS, serta HTTP atau HTTPS ke origin setiap target yang sedang diverifikasi (OI-27) |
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
| Kebijakan restart | Hanya `worker` dan `mobsf` (OI-07; perbaiki dengan P-CFG-02) | Tidak ada di berkas; penanganan oleh Coolify sendiri belum diverifikasi (OI-29) | Semua layanan `unless-stopped` |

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
- Kode sumber RiftScope pada commit rilis (untuk panduan ini, `8dd5ece`), dan akses keluar untuk build (§3.2).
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
5. Lakukan penerapan (deploy). Coolify membangun kedua image, menjalankan PostgreSQL, membuat `SERVICE_PASSWORD_64_SECRETKEY` (rahasia sesi), `SERVICE_USER_POSTGRES` dan `SERVICE_PASSWORD_POSTGRES` (kredensial basis data), serta `SERVICE_PASSWORD_ADMIN` (administrator pertama), dan memberi `web` sebuah domain dengan TLS.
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
**Jika gagal:** jika langkah 5 melaporkan bahwa suatu image tidak ada, ulangi langkah 3 atau 4. Jika langkah 3 melaporkan bahwa berkas env `deploy/offline.env` tidak ditemukan, jalankan `cp deploy/offline.env.example deploy/offline.env` lalu ulangi langkah 3 (OI-28). Untuk alat yang tidak ada, lihat TS-36.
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

Cara administrator pertama dibuat: setiap kali kontainer `api` dimulai, kontainer itu menjalankan `python -m app.seed` setelah migrasi. Jika belum ada pengguna dengan peran **Admin**, proses seed membuat satu pengguna dengan email `RS_ADMIN_EMAIL` (diubah ke huruf kecil) dan nama `RS_ADMIN_NAME`. Proses ini menggunakan `RS_ADMIN_PASSWORD` hanya jika panjangnya minimal 12 karakter dan tidak diawali `change-me`. Jika tidak, proses ini membuat kata sandi 24 karakter dan menuliskannya sekali ke log `api` sebagai `Seeded admin <email> with generated password: <password>`. Selama masih ada Admin, setiap kali kontainer dimulai lagi, log mencatat `Admin already present; nothing to seed`, dan mengubah `RS_ADMIN_EMAIL` atau `RS_ADMIN_PASSWORD` tidak berpengaruh apa pun. Administrator pertama tetap dibuat meskipun batas seat dalam lisensi telah tercapai.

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
2. Terapkan. Root: `docker compose up -d`. Air-gapped: `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml up -d`. Coolify: lakukan penerapan ulang (redeploy) resource tersebut. Compose hanya membuat ulang kontainer yang konfigurasinya berubah.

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

## 6. Pengguna, peran, dan akses

### 6.1 Peran dan matriks izin

RiftScope memiliki lima peran. Rute dilindungi oleh izin (permission), yang ditegakkan oleh API; beberapa aturan juga memeriksa peran itu sendiri (pembatasan client viewer, perlindungan administrator terakhir, seat penguji). Aplikasi web hanya menyembunyikan apa yang tidak dapat dilakukan pengguna. Tabel di bawah dihasilkan dari `api/app/rbac.py` (`ROLE_PERMISSIONS`). Judul kolom adalah nilai peran yang dipakai API; aplikasi web menampilkan `ClientViewer` sebagai **Client viewer**.

| Izin | Admin | Lead | Tester | Developer | ClientViewer | Arti |
|---|---|---|---|---|---|---|
| `users:read` | ✓ | ✓ | — | — | — | Melihat **Govern → Users** dan daftar peran. |
| `users:manage` | ✓ | — | — | — | — | Menambahkan pengguna, mengubah peran, organisasi, atau status aktifnya, dan menghapusnya (hanya oleh orang); mencantumkan dan mencabut token API milik siapa pun (token API boleh melakukan hal ini). |
| `orgs:manage` | ✓ | — | — | — | — | Melihat **Govern → Organizations** serta menambahkan atau mengganti nama organisasi klien. |
| `projects:read` | ✓ | ✓ | ✓ | ✓ | ✓ | Melihat proyek dan dokumennya (client viewer: hanya milik organisasinya sendiri). |
| `projects:manage` | ✓ | ✓ | — | — | — | Membuat, mengubah, mengaktifkan, dan menutup proyek; mengunggah Rules of Engagement; memberikan (hanya oleh orang) dan mencabut otorisasi pengujian destruktif; menghubungkan pelacak isu suatu proyek. |
| `projects:delete` | ✓ | — | — | — | — | Menghapus proyek beserta semua yang tercatat di bawahnya. Hanya oleh orang. |
| `targets:read` | ✓ | ✓ | ✓ | ✓ | — | Melihat target, pemindaian, status pemindaian, jadwal, spesifikasi, dan analisis APK. |
| `targets:manage` | ✓ | ✓ | — | — | — | Menambahkan, mengubah, dan menghapus target, menetapkan kredensial target dan pengaturan pemindaian per target, menandai target siap. |
| `targets:verify` | ✓ | ✓ | — | — | — | Memverifikasi kepemilikan target (DNS, berkas well-known, surat), menyetujui surat (hanya oleh orang), mencabut verifikasi. |
| `scans:run` | ✓ | ✓ | ✓ | — | — | Merencanakan, menyetujui (hanya oleh orang), dan menghentikan pemindaian; jadwal dan uji ulang; Test login; unggahan APK; mengaktifkan kill switch dan melanjutkan kembali (hanya oleh orang); membaca konfigurasi pemindaian dan pemantau pemindaian. Memakai satu seat penguji. |
| `findings:read` | ✓ | ✓ | ✓ | ✓ | ✓ | Melihat temuan dan temuan APK. |
| `findings:write` | ✓ | ✓ | ✓ | — | — | Mencatat temuan secara manual; juga yang diperlukan untuk menerapkan usulan AI remediasi atau tinjauan APK. |
| `findings:triage` | ✓ | ✓ | — | ✓ | — | Mengubah status dan tingkat keparahan temuan, menerima risiko (hanya oleh orang), mengelola aturan positif palsu (false positive), membuat dan menyinkronkan isu di pelacak isu. |
| `reports:read` | ✓ | ✓ | ✓ | ✓ | ✓ | Melihat dan mengunduh laporan. |
| `reports:generate` | ✓ | ✓ | ✓ | — | — | Membuat laporan (disimpan dan diaudit). |
| `audit:read` | ✓ | ✓ | — | — | — | Melihat **Govern → Audit log**, memverifikasi rantai hash, dan melihat pengawasan AI. |
| `system:manage` | ✓ | — | — | — | — | **System → Licensing & Offline** (lisensi, bundel, pembaruan definisi), **System → Notifications**, dan perubahan di **System → Scan configuration** (pengaturan mesin, preset, template Nuclei, aturan header, daftar probe, aturan APK, impor, pengembalian versi). |
| `ai:propose` | ✓ | ✓ | ✓ | ✓ | — | Membuka **System → AI Console** dan meminta usulan AI. |
| `ai:approve` | ✓ | ✓ | — | — | — | Menyetujui atau menolak usulan AI; menerapkan suatu usulan juga memerlukan izin yang dibutuhkan perubahannya (misalnya `findings:triage` untuk usulan triase). Hanya oleh orang. |
| Jumlah izin yang dimiliki | 19 | 15 | 8 | 6 | 3 | |

"Hanya oleh orang" berarti rute tersebut menolak permintaan yang dibuat dengan token API (§6.4). Beberapa tindakan memerlukan dua hal: misalnya, menerapkan usulan AI memerlukan `ai:approve` dan izin milik agen tersebut, dan pekerjaan yang memulai pemindaian juga diperiksa terhadap lisensi (§7.1).

Yang ditampilkan aplikasi web tentang setiap peran ketika Anda memilihnya:

| Peran | Petunjuk yang ditampilkan di **Add user** | Memakai seat penguji |
|---|---|---|
| Admin | Everything, including user management | Ya |
| Lead | Runs projects, verifies targets, triages | Ya |
| Tester | Runs approved scans and writes findings | Ya |
| Developer | Reads and triages findings for their systems | Tidak |
| Client viewer | Read-only view of projects and reports | Tidak |

Seat penguji dipakai oleh setiap pengguna aktif yang perannya memiliki `scans:run` (Admin, Lead, Tester). Lisensi menentukan berapa banyak seat yang tersedia (§7.1).

**Sumber:** `api/app/rbac.py` (`Role`, `Permission`, `ROLE_PERMISSIONS`), `api/app/deps.py` (`require`, `require_human`), `api/app/routers/*.py` (dependensi izin), `api/app/routers/api_tokens.py` (`list_all_tokens`, `revoke_token`), `api/app/routers/ai.py` (pemeriksaan `apply_permission`), `api/app/entitlements.py` (`SEAT_ROLES`), `web/src/features/users/UsersPage.tsx` (`ROLES`)

### 6.2 Mengelola akun pengguna

Aturan yang ditegakkan API:

- **Email** bersifat unik dan disimpan dalam huruf kecil. **Password** bersifat opsional (minimal 12 karakter); akun tanpa kata sandi hanya dapat masuk melalui SSO dan menampilkan **Awaiting SSO** sampai akun itu tertaut ke SSO.
- **Seat:** menambahkan, mengaktifkan kembali, atau menaikkan pengguna menjadi Admin, Lead, atau Tester ditolak ketika semua seat penguji sudah terpakai (TS-21). Developer dan client viewer tidak memakai seat.
- **Sesi berakhir saat ada perubahan:** perubahan peran atau organisasi, penonaktifan, dan pengaktifan kembali semuanya langsung mengakhiri sesi pengguna tersebut. Penonaktifan juga mencabut setiap token API yang masih berfungsi milik pengguna tersebut; pengaktifan kembali tidak menghidupkannya lagi (§6.4).
- **Administrator terakhir:** Admin aktif terakhir tidak dapat diturunkan perannya, dinonaktifkan, atau dihapus, dan tidak seorang pun dapat menurunkan peran, menonaktifkan, atau menghapus dirinya sendiri.
- **Penghapusan hanya tanpa riwayat:** akun hanya dapat dihapus jika tidak ada rekaman pekerjaan yang menyebutkannya. Proyek, target, pemindaian, temuan, laporan, dan pengaturan mencatat siapa yang membuat atau menyetujuinya, dan foreign key basis data menolak penghapusan selama masih ada baris semacam itu; RiftScope kemudian menjawab bahwa akun tidak dapat dihapus dan sebaiknya dinonaktifkan. Jika penghapusan berhasil, token API pengguna ikut terhapus, temuan yang ditugaskan kepadanya menjadi tanpa penanggung jawab, dan log audit mempertahankan entrinya (entri tersebut menyebut pelaku berdasarkan email).
- **Tanpa reset kata sandi:** administrator tidak dapat menetapkan atau mereset kata sandi pengguna lain, dan tidak ada perintah untuk membuka kunci (OI-08). Pertahankan setidaknya dua administrator (HC-11).
- **Audit:** `user.create`, `user.role_change`, `user.organization_change`, `user.activate`, `user.deactivate`, `user.delete`. Penonaktifan atau pengaktifan kembali juga mencatat satu `api_token.revoke` untuk setiap token yang dicabutnya, dengan Admin yang melakukan perubahan itu sebagai pelaku serta `name`, `prefix`, `owner`, `own: false`, dan `reason` (`"user deactivated"` atau `"user re-enabled"`) dalam detailnya.

Prosedur ini memerlukan `users:manage` (Admin) dan orang yang sudah masuk: token API ditolak.

#### P-USR-01 Menambahkan pengguna

**Siapa:** Admin.
**Kapan:** seseorang memerlukan akses.
**Sebelum memulai:** untuk client viewer, organisasinya sudah ada (P-USR-05) dan lisensi mencakup akun client viewer (Professional atau lebih tinggi).

**Langkah:**

1. Buka **Govern → Users** dan pilih **Add user**.
2. Isi **Email** dan, secara opsional, **Name**. Pilih **Role**; untuk **Client viewer**, pilih juga **Organization**.
3. Isi **Password** minimal 12 karakter, atau biarkan kosong untuk akun khusus SSO.
4. Pilih **Add user**.

**Verifikasi:** muncul pemberitahuan "<email> added as <role>" dan pengguna tercantum sebagai **Active**. Jika Anda menetapkan kata sandi, berikan kepada orang tersebut melalui kanal yang aman dan minta ia menggantinya (menu akun → **Change password**).
**Jika gagal:** TS-21 (batas seat, client viewer tidak dilisensikan, email sudah ada).
**Pembatalan / rollback:** hapus akun (P-USR-04) selama akun itu belum memiliki riwayat, atau nonaktifkan (P-USR-03).
**Sumber:** `api/app/routers/users.py` (`create_user`, `_organization_for`), `api/app/schemas.py` (`UserCreateIn`), `api/app/entitlements.py` (`assert_user_change`), `web/src/features/users/UsersPage.tsx`

#### P-USR-02 Mengubah peran pengguna

**Siapa:** Admin.
**Kapan:** tugas seseorang berubah.
**Sebelum memulai:** pastikan masih ada seat kosong jika peran barunya Admin, Lead, atau Tester.

**Langkah:**

1. Buka **Govern → Users**.
2. Pada baris pengguna, buka menu peran (berlabel **Role for <email>**) dan pilih peran baru.
3. Jika peran barunya **Client viewer**, dialog **Make <email> a client viewer** terbuka: pilih **Organization** lalu pilih **Change role**.

**Verifikasi:** baris tersebut menampilkan peran baru; pemberitahuan menyatakan bahwa sesi yang ada telah dikeluarkan; log audit menampilkan `user.role_change`.
**Jika gagal:** TS-21.
**Pembatalan / rollback:** pilih lagi peran sebelumnya.
**Sumber:** `api/app/routers/users.py` (`update_user`), `web/src/features/users/UsersPage.tsx`

#### P-USR-03 Menonaktifkan atau mengaktifkan kembali akun

**Siapa:** Admin.
**Kapan:** seseorang keluar, diskors, atau kembali. Menonaktifkan adalah cara biasa untuk mencabut akses, karena sebagian besar akun tidak dapat dihapus.
**Sebelum memulai:** tidak ada.

**Langkah:**

1. Buka **Govern → Users** lalu buka **Actions for <email>** pada baris pengguna.

   > **Catatan:** Menonaktifkan akun juga mencabut setiap token API miliknya yang masih berfungsi; token yang sudah kedaluwarsa tetap berstatus **Expired**. Mengaktifkan kembali akun tidak menghidupkan lagi token yang telah dicabut: pengguna membuat token baru (P-USR-07). Jika **Other users' tokens** masih mencantumkan token milik pengguna yang dinonaktifkan dengan status **Active**, token itu tersisa dari build sebelumnya: token tersebut ditolak selama akun dinonaktifkan, dan pengaktifan kembali akun mencabutnya, dengan `reason` `user re-enabled` pada entri auditnya.

2. Pilih **Disable account…**, baca dialog **Disable <email>?**, lalu pilih **Disable account**. Untuk memberikan akses kembali, pilih **Re-enable account**.

**Verifikasi:** baris tersebut menampilkan **Disabled** (atau **Active**), dan pemberitahuan menyatakan "All of their sessions ended and their API tokens were revoked." (atau "They can sign in again. API tokens revoked when they were disabled stay revoked."). Log audit menampilkan `user.deactivate` dan satu `api_token.revoke` untuk setiap token yang dicabut (atau `user.activate`, ditambah satu `api_token.revoke` dengan `reason` `user re-enabled` untuk setiap token yang tersisa dari build sebelumnya). Di **Other users' tokens**, token milik pengguna tersebut ditampilkan sebagai **Revoked** (yang sudah kedaluwarsa sebagai **Expired**), juga setelah akun diaktifkan kembali.
**Jika gagal:** TS-21 (admin aktif terakhir, atau diri Anda sendiri).
**Pembatalan / rollback:** aktifkan kembali atau nonaktifkan lagi; token API yang telah dicabut tetap dicabut.
**Sumber:** `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`authenticate`, `revoke_all`), `web/src/features/users/UsersPage.tsx`, `web/src/features/account/ApiTokensPage.tsx`

#### P-USR-04 Menghapus akun

**Siapa:** Admin.
**Kapan:** akun dibuat karena kekeliruan atau tidak pernah dipakai selain untuk masuk.
**Sebelum memulai:** terima bahwa penghapusan akan ditolak jika ada proyek, target, pemindaian, temuan, laporan, atau pengaturan yang menyebutkan akun tersebut; nonaktifkan akun itu sebagai gantinya (P-USR-03).

**Langkah:**

1. Buka **Govern → Users**, buka **Actions for <email>**, lalu pilih **Delete user…**.
2. Baca dialog **Delete <email>?** lalu pilih **Delete user**.

**Verifikasi:** pengguna tidak lagi tercantum; log audit menampilkan `user.delete`; email tersebut dapat dipakai lagi.
**Jika gagal:** pemberitahuan "User not deleted" dengan `This account is recorded on work in RiftScope (projects, targets, scans, findings, reports or settings), so it cannot be deleted. Disable it instead.`; lihat TS-21.
**Pembatalan / rollback:** tidak ada: tambahkan pengguna itu lagi (P-USR-01). Entri audit sebelumnya tetap menyebut akun lama berdasarkan email.
**Sumber:** `api/app/routers/users.py` (`delete_user`, `_HAS_HISTORY`), `web/src/features/users/UsersPage.tsx`

### 6.3 Organisasi dan client viewer

*Organisasi* adalah klien yang proyeknya Anda jalankan. Proyek dimiliki oleh suatu organisasi.

- *Peran staf* (Admin, Lead, Tester, Developer) melihat semua organisasi dan tidak dapat ditugaskan ke salah satunya: API menolak dengan `Only a client viewer is assigned to an organization`.
- *Client viewer* tergabung dalam tepat satu organisasi dan hanya melihat proyek, temuan, laporan, dan dokumen milik organisasi itu, dengan catatan organisasi disembunyikan. Pembatasan bersifat gagal-tertutup (fail closed): client viewer tanpa organisasi tidak melihat apa pun, dan **Govern → Users** menandainya dengan **No organization — sees nothing**.
- Membuat client viewer, atau mengubah pengguna menjadi client viewer, memerlukan fitur lisensi `client_portal` (Professional atau lebih tinggi). Pembuatan akun otomatis melalui SSO tidak pernah membuat client viewer.
- Memindahkan client viewer ke organisasi lain mengakhiri sesinya.
- Jumlah organisasi dibatasi oleh lisensi (`organizations`: 1 pada Community dan Standard). Nama bersifat unik. **Govern → Organizations** hanya dapat menambahkan organisasi; penggantian nama dapat dilakukan melalui `PATCH /api/organizations/{org_id}`, dan tidak ada penghapusan (OI-22).

#### P-USR-05 Menambahkan organisasi

**Siapa:** Admin (`orgs:manage`).
**Kapan:** sebelum membuka proyek untuk klien baru, atau sebelum menambahkan client viewer milik klien tersebut.
**Sebelum memulai:** lisensi mengizinkan satu organisasi lagi.

**Langkah:**

1. Buka **Govern → Organizations** dan pilih **Add organization**.
2. Isi **Name** dan, secara opsional, **Notes** (tidak pernah ditampilkan kepada client viewer).
3. Pilih **Add organization**.

**Verifikasi:** organisasi tersebut tercantum; log audit menampilkan `organization.create`.
**Jika gagal:** `An organization with that name exists`, atau penolakan batas yang menyebut `organizations` (TS-21).
**Pembatalan / rollback:** tidak ada penghapusan. Ganti namanya melalui API jika namanya keliru.
**Sumber:** `api/app/routers/organizations.py`, `api/app/scoping.py`, `web/src/features/organizations/OrganizationsPage.tsx`

#### P-USR-06 Memindahkan client viewer ke organisasi lain

**Siapa:** Admin.
**Kapan:** kontak klien berpindah organisasi, atau ditugaskan ke organisasi yang salah.
**Sebelum memulai:** organisasi tujuan sudah ada.

**Langkah:**

1. Buka **Govern → Users**, buka **Actions for <email>**, lalu pilih **Change organization…**.
2. Di **Organization for <email>**, pilih **Organization** lalu pilih **Save**.

**Verifikasi:** baris tersebut menampilkan organisasi baru; log audit menampilkan `user.organization_change`; pengguna harus masuk lagi.
**Jika gagal:** TS-21.
**Pembatalan / rollback:** ulangi dengan organisasi sebelumnya.
**Sumber:** `api/app/routers/users.py` (`update_user`), `web/src/features/users/UsersPage.tsx` (`AssignOrganizationDialog`)

### 6.4 Token API

Token API pribadi (`Authorization: Bearer rs_…`) memungkinkan skrip atau pipeline bertindak atas nama pemiliknya.

Yang *dapat* dilakukan token: semua yang diizinkan peran pemiliknya pada saat setiap permintaan dibuat (perubahan peran langsung berlaku). Token **Read-only** hanya dapat membuat permintaan `GET`, `HEAD`, dan `OPTIONS`. Permintaan yang hanya membawa token, tanpa cookie sesi, tidak memerlukan header CSRF.

Yang *tidak dapat* dilakukan token: rute berikut memerlukan orang yang sudah masuk dan menjawab `This action needs a signed-in person: API tokens cannot approve or grant`:

- menyetujui atau menolak pemindaian; menyetujui jadwal atau menjalankannya sekarang; menyetujui katalog fungsi untuk pemindaian Focus;
- menyetujui surat kepemilikan (untuk satu target, atau yang dipakai bersama oleh suatu proyek);
- memberikan otorisasi pengujian destruktif; menerima risiko atas suatu temuan;
- menyetujui, menolak, atau mempromosikan usulan AI; melanjutkan pemindaian setelah kill switch;
- membuat, mengubah, atau menghapus pengguna; membuat token API; mengganti kata sandi; menghapus proyek.

Siklus hidup:

- Token terdiri dari `rs_` dan 43 karakter acak, ditampilkan *sekali* saat dibuat. RiftScope hanya menyimpan hash SHA-256-nya dan prefiks tampilan (`rs_` dan 8 karakter).
- Kedaluwarsa: 30 hari, 90 hari (bawaan), 180 hari, atau 1 tahun (maksimum); paling banyak 25 token aktif per pengguna.
- Membuat token memerlukan fitur lisensi `api_tokens` (Standard atau lebih tinggi); token yang sudah dibuat tetap berfungsi jika lisensi berakhir.
- Token berhenti berfungsi ketika dicabut atau ketika kedaluwarsa, dan ditolak selama penggunanya dinonaktifkan. Token tetap berfungsi setelah penggantian kata sandi, penguncian akun, atau `RS_PASSWORD_LOGIN_ENABLED=false`. Token tidak bergantung pada `RS_SECRET_KEY`.
- Menonaktifkan pengguna mencabut setiap tokennya yang masih berfungsi; token yang sudah kedaluwarsa tetap berstatus `expired`. Mengaktifkan kembali pengguna tidak menghidupkan lagi token yang telah dicabut, dan mencabut setiap token yang masih dimiliki akun yang dinonaktifkan oleh build sebelumnya: pengguna membuat token baru (P-USR-07).
- Audit: `api_token.create` dan `api_token.revoke` (nama dan prefiks, tidak pernah tokennya); setiap tindakan yang dilakukan dengan token membawa `via_token` beserta prefiksnya dalam detail auditnya.

#### P-USR-07 Membuat token API

**Siapa:** setiap pengguna yang sudah masuk, untuk dirinya sendiri.
**Kapan:** pipeline atau pemeriksaan pemantauan memerlukan akses API.
**Sebelum memulai:** lisensi dengan `api_tokens`. Untuk memantau pemantau pemindaian, pemilik token memerlukan `scans:run`; akun khusus dengan peran tersebut memakai satu seat penguji.

**Langkah:**

1. Buka **Account menu** → **API tokens** dan pilih **Create token**.
2. Isi **Name** (tempat token akan dipakai), pilih **Expires after**, dan centang **Read-only** kecuali pipeline harus mengubah sesuatu.
3. Pilih **Create token**.
4. Di **Copy your token now**, salin token dan simpan di penyimpanan rahasia Anda.

**Verifikasi:** token tercantum di **Your tokens** sebagai aktif; `curl -fsS -H "Authorization: Bearer <token>" <base-url>/api/auth/me` mengembalikan akun Anda.
**Jika gagal:** `You already have 25 active tokens; revoke one first`, atau penolakan fitur (TS-21).
**Pembatalan / rollback:** cabut token tersebut (P-USR-08).
**Sumber:** `api/app/api_tokens.py`, `api/app/routers/api_tokens.py`, `api/app/deps.py` (`require_human`), `api/app/main.py` (`csrf_and_headers`), `web/src/features/account/ApiTokensPage.tsx`

#### P-USR-08 Meninjau dan mencabut token API

**Siapa:** setiap pengguna untuk tokennya sendiri; Admin (`users:manage`) untuk token semua orang.
**Kapan:** tinjauan bulanan, ketika seseorang keluar, atau ketika suatu token mungkin bocor.
**Sebelum memulai:** tidak ada.

**Langkah:**

1. Buka **Account menu** → **API tokens**. Admin juga melihat **Other users' tokens**, dengan pemilik, akses, status, kedaluwarsa, dan pemakaian terakhir.
2. Pilih **Revoke** pada token tersebut, lalu **Revoke token** di dialog.

**Verifikasi:** token ditampilkan sebagai dicabut; permintaan dengan token itu dijawab `401` dengan `Invalid, expired or revoked API token`; log audit menampilkan `api_token.revoke`.
**Jika gagal:** `API token not found` berarti token itu milik orang lain dan Anda bukan Admin.
**Pembatalan / rollback:** tidak ada: token yang telah dicabut tidak dapat dipulihkan; buat token baru.
**Sumber:** `api/app/routers/api_tokens.py` (`list_all_tokens`, `revoke_token`), `api/app/api_tokens.py` (`authenticate`), `web/src/features/account/ApiTokensPage.tsx`

### 6.5 Keamanan masuk

- **Kata sandi:** di-hash dengan Argon2; minimal 12 karakter.
- **Penguncian akun:** setelah `RS_MAX_FAILED_LOGINS` (10) kali gagal masuk, akun dikunci selama `RS_LOCKOUT_MINUTES` (15). Kegagalan dihitung secara atomik, dan kata sandi saat ini yang salah di **Change password** juga dihitung. Akun yang terkunci menjawab persis seperti kata sandi yang salah (`Invalid email or password`), dan **Change password** menjawab `Too many wrong attempts. Try again later.` Kunci hanya berakhir setelah waktunya lewat; tidak ada pembukaan kunci manual (OI-08). Masuk melalui SSO dan token API tidak terpengaruh oleh kunci tersebut.
- **Sesi:** token bertanda tangan (HS256, dengan kunci `RS_SECRET_KEY`) di cookie `rs_session` yang `HttpOnly` dan `SameSite=Lax`, berlaku selama `RS_SESSION_TTL_MINUTES` dan `Secure` di belakang https. Setiap pengguna memiliki versi sesi: keluar (yang mengakhiri sesi pengguna di setiap perangkat), penggantian kata sandi (yang mengakhiri setiap sesi lainnya), perubahan peran atau organisasi, penonaktifan, dan pengaktifan kembali semuanya menaikkan versi itu, dan setiap sesi yang lebih lama kemudian dijawab `Session is no longer valid`. Merotasi `RS_SECRET_KEY` mengakhiri setiap sesi dari setiap pengguna (§9.7).
- **CSRF:** setiap permintaan selain `GET`, `HEAD`, dan `OPTIONS` harus mengirim header `X-RiftScope-CSRF: 1`, termasuk permintaan masuk, kecuali permintaan itu diautentikasi dengan token API dan tidak membawa cookie sesi; jika tidak, permintaan dijawab `403` dengan `Missing CSRF header`. Aplikasi web mengirim header tersebut.
- **Audit:** `auth.login` (dengan `method` `password` atau `sso`), `auth.login_failed`, `auth.lockout`, `auth.logout`, `user.password_change`, `user.sso_link`. Alamat yang dicatat berasal dari `X-Real-IP` (§5.3).

#### P-USR-09 Mengakhiri sesi pengguna

**Siapa:** Admin.
**Kapan:** perangkat hilang, sesi mungkin dicuri, atau akses harus segera dihentikan.
**Sebelum memulai:** jika orang tersebut tetap boleh memiliki akses, catat token aktifnya di **Other users' tokens** (P-USR-08): ia akan memerlukan token baru.

**Langkah:**

> **Peringatan:** Menonaktifkan akun juga mencabut setiap token API miliknya yang masih berfungsi, dan mengaktifkannya kembali tidak menghidupkan lagi token tersebut. Pipeline yang menggunakan token itu ditolak sampai pengguna membuat token baru (P-USR-07).

1. Nonaktifkan akun (P-USR-03, **Disable account…**). Semua sesinya berakhir dan token API-nya dicabut.
2. Jika orang tersebut tetap boleh memiliki akses, pilih **Re-enable account**. Ia masuk lagi dan membuat token API baru jika memerlukannya.

**Verifikasi:** log audit menampilkan `user.deactivate` dan satu `api_token.revoke` untuk setiap token yang dicabut (dan `user.activate`); permintaan berikutnya dari pengguna dalam sesi lama dijawab `Session is no longer valid`.
**Jika gagal:** Anda tidak dapat melakukan ini terhadap diri sendiri; keluarlah, yang mengakhiri sesi Anda di setiap perangkat.
**Pembatalan / rollback:** tidak ada: sesi yang telah berakhir dan token API yang telah dicabut tidak dapat dipulihkan.
**Sumber:** `api/app/security.py`, `api/app/sessions.py`, `api/app/deps.py` (`get_current_user`), `api/app/routers/auth.py` (`login`, `logout`, `change_password`, `_record_failed_login`), `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`revoke_all`), `api/app/main.py` (`csrf_and_headers`)
## 7. Lisensi

### 7.1 Konsep lisensi

Lisensi RiftScope ditentukan oleh edisi, jangka waktu (term) dan batas. Lisensi adalah dokumen bertanda tangan vendor yang diverifikasi RiftScope secara luring (offline); tidak ada server lisensi. Daftar fitur lengkap ada di `docs/licensing.md`; format pada tingkat field ada di US-TSD §6.

| | Community | Standard | Professional | Enterprise |
|---|---|---|---|---|
| Lisensi | tidak ada | bertanda tangan | bertanda tangan | bertanda tangan |
| Seat penguji (bawaan) | 2 | 5 | 10 | tanpa batas |
| Target aktif (bawaan) | 5 | 50 | 250 | tanpa batas |
| Pemindaian serentak (bawaan) | 1 | 2 | 4 | tanpa batas |
| Organisasi (bawaan) | 1 | 1 | tanpa batas | tanpa batas |
| Menambahkan | pemindaian dengan pemeriksaan bawaan, laporan (dengan watermark) | laporan tanpa watermark, pemindaian terautentikasi, Nuclei, ZAP, pengujian destruktif, jadwal, token API, notifikasi, pembaruan definisi | pemindaian Focus, sinkronisasi pelacak isu (issue tracker), AI berbasis model, provisioning SSO, client viewer | modul Mobile (add-on atau modul tambahan untuk Standard dan Professional) |

`limits` milik lisensi menggantikan nilai bawaan; `0` berarti tanpa batas. Jangka waktu yang tersedia adalah `subscription` (penggunaan dan pembaruan hingga tanggal kedaluwarsa), `perpetual` (penggunaan tidak pernah berakhir; pembaruan hingga tanggal yang tercantum dalam lisensi), `trial` (laporan diberi watermark apa pun edisinya) dan `engagement` (lisensi singkat untuk satu asesmen).

| Keadaan lisensi | Tampil di **Licensing & Offline** | Edisi yang berlaku |
|---|---|---|
| Tidak ada lisensi | **Unlicensed** | Community |
| Valid | **Licensed** | Edisi lisensi tersebut |
| Masa tenggang: sudah kedaluwarsa, masih dalam `grace_days` (14 hari kecuali lisensi menentukan lain) | **Grace period** | Edisi lisensi tersebut |
| Kedaluwarsa dan melewati masa tenggang | **Expired** | Community |
| Tidak valid: tanda tangan digital tidak cocok, format rusak, atau terikat ke instalasi lain | **Invalid** | Community |
| Aktivasi wajib dan masa 30 hari telah lewat | **Not activated** | Community |

Aturan yang selalu berlaku:

- Gerbang otorisasi, kill switch (penghenti darurat), setiap kontrol keamanan lainnya, dan proses masuk tidak pernah dibatasi oleh lisensi.
- Batas hanya menghentikan penambahan. Apa pun yang sudah ada tidak dihapus atau dikunci ketika lisensi berakhir atau batas diturunkan; data tetap dapat dibaca dan diekspor.
- Lisensi diperiksa di setiap titik dimulainya pekerjaan: perencanaan, persetujuan, dimulainya pemindaian dari antrean, berjalannya jadwal, dan uji ulang. Tindakan yang ditolak dijawab `403` dengan `code` `feature`, `limit` atau `entitlement`.
- **Kepercayaan:** lisensi hanya terverifikasi terhadap kunci vendor tepercaya: kunci yang tertanam dalam image (`api/vendor-keys/`); jika tidak ada, kunci dalam `RS_VENDOR_PUBLIC_KEY`, ditambah kunci pengembangan dalam mode pengembangan bila `RS_TRUST_DEV_VENDOR_KEY` memintanya. Tanpa kunci tepercaya, tidak ada lisensi yang dapat dipasang dan RiftScope berjalan sebagai Community.
- **ID instalasi:** dibuat sekali dan disimpan di basis data (`rsi_` diikuti 32 digit heksadesimal), ditampilkan di bawah **This installation**. Lisensi yang memiliki `instance` hanya berfungsi pada instalasi tersebut. Memulihkan basis data mempertahankan ID ini; basis data baru mendapat ID baru, dan lisensi yang terikat kemudian terbaca tidak valid (§9.5).
- **Jam sistem:** kedaluwarsa dinilai terhadap tanggal yang lebih akhir antara tanggal hari ini dan tanggal terakhir yang pernah dilihat instalasi ini. Memundurkan jam tidak menghidupkan kembali lisensi; memajukannya secara keliru memindahkan tanggal tersebut ke depan secara permanen (HC-21).

**Sumber:** `api/app/entitlements.py` (`EDITION_FEATURES`, `EDITION_LIMITS`, `current`, `assert_user_change`), `api/app/offline/license.py` (`verify`, `GRACE_DAYS`, `ACTIVATION_GRACE_DAYS`), `api/app/offline/service.py` (`observe_date`, `installation_id`, `verify_license`), `api/app/offline/trust.py`, `docs/licensing.md`, `web/src/features/system/OfflinePage.tsx` (`STATE`)

### 7.2 Memasang lisensi

Lisensi datang sebagai file `.riftlicense` (paling besar 64 KB) atau sebagai kunci lisensi (`RSK1-…`), yaitu dokumen bertanda tangan yang sama dalam bentuk teks. Kunci aktivasi dari vendor dipasang dengan cara yang sama. Pemasangan ditolak jika dokumen tidak terverifikasi, formatnya rusak, terikat ke instalasi lain, sudah kedaluwarsa, atau diterbitkan sebelum lisensi yang sudah terpasang (lisensi yang lebih lama tidak dapat menggantikan yang lebih baru). Tidak ada perintah untuk mencopot lisensi.

#### P-LIC-01 Memasang lisensi

**Siapa:** Admin (`system:manage`).
**Kapan:** setelah instalasi, dan setiap kali vendor mengirim lisensi baru.
**Sebelum memulai:** pemeriksaan 6 dalam P-INS-06 menunjukkan kunci vendor tepercaya; jika lisensi akan diikat ke instalasi, vendor sudah menerima **Installation ID** Anda.

**Langkah:**

1. Buka **System → Licensing & Offline**.
2. Di panel **License**, pilih **Install license** (Pasang lisensi).
3. Pilih **Upload file** lalu pilih file `.riftlicense`, atau pilih **Paste a license key**, tempelkan kunci ke **License key** lalu pilih **Install**.

**Verifikasi:** panel menampilkan **Licensed** beserta **Edition**, **Term**, **Organization**, **License ID**, **Issued**, **Expires** dan **Updates until**; **Bound to** menampilkan instalasi ini untuk lisensi yang terikat; log audit menampilkan `license.install`.
**Jika gagal:** muncul notifikasi "Rejected" beserta alasannya (untuk kunci yang ditempelkan, alasan tampil di bawah **License key**); lihat TS-22 (dokumen ditolak) dan TS-23 (kunci ditolak).
**Pembatalan / rollback:** tidak ada; untuk menggantinya, pasang lisensi yang diterbitkan pada hari yang sama atau sesudahnya.

Untuk memasang melalui API (misalnya dalam instalasi otomatis), masuklah dengan cookie jar lalu kirim filenya:

```bash
curl -fsS -c rs-cookies -H 'X-RiftScope-CSRF: 1' -H 'Content-Type: application/json' \
  -d '{"email":"<admin-email>","password":"<admin-password>"}' <base-url>/api/auth/login > /dev/null
curl -fsS -b rs-cookies -H 'X-RiftScope-CSRF: 1' -F "file=@<license>.riftlicense" <base-url>/api/system/license
rm rs-cookies
```

Untuk kunci lisensi, kirim `-F "key=<RSK1-key>"` sebagai ganti file. File cookie menyimpan sesi yang valid hingga sesi tersebut kedaluwarsa (`RS_SESSION_TTL_MINUTES`), jadi hapus file itu seperti ditunjukkan, dan kata sandi tetap tercatat di riwayat shell Anda kecuali Anda menghapusnya. (`deploy/README.md` menampilkan `curl -u` untuk keperluan ini, yang tidak diterima oleh API: OI-05.)

**Sumber:** `api/app/routers/offline.py` (`install_license`), `api/app/offline/service.py` (`install_license`, `install_license_key`), `api/app/offline/license.py` (`MAX_LICENSE_BYTES`), `api/app/routers/auth.py` (`login`), `api/app/main.py` (`csrf_and_headers`), `web/src/features/licensing/InstallLicense.tsx`, `web/src/features/system/OfflinePage.tsx`

### 7.3 Aktivasi

Lisensi yang diterbitkan dengan aktivasi wajib berfungsi penuh selama 30 hari sejak hari pertama lisensi itu dipasang pada instalasi ini (dihitung terhadap tanggal tertinggi yang pernah tercatat oleh jam sistem). Setelah itu instalasi berjalan sebagai Community sampai lisensi diikat ke instalasi ini; tidak ada yang hilang selama itu. Lisensi yang sudah terikat (diterbitkan untuk ID instalasi ini) tidak memerlukan aktivasi. Selama aktivasi masih tertunda, **Licensing & Offline** menampilkan panel **Activate** beserta sisa harinya.

#### P-LIC-02 Aktivasi luring

**Siapa:** Admin (`system:manage`), bersama vendor.
**Kapan:** lisensi yang memerlukan aktivasi telah dipasang, dan instalasi tidak dapat menjangkau Update Server (server pembaruan).
**Sebelum memulai:** lisensi sudah dipasang (P-LIC-01).

**Langkah:**

1. Buka **System → Licensing & Offline**. Di panel **Activate**, langkah 1 menampilkan **Activation request** (`RSR1-…`). Salin, atau pilih **Download**.
2. Kirim permintaan aktivasi tersebut ke vendor melalui saluran apa pun. Permintaan ini tidak rahasia; isinya ID lisensi, ID instalasi, organisasi, versi RiftScope, dan tanggal.
3. Setelah vendor mengirim kunci aktivasi, tempelkan ke **Activation key** (langkah 3 pada panel) lalu pilih **Install**.

**Verifikasi:** panel **Activate** menghilang; lisensi menampilkan **Licensed** dan **Bound to** instalasi ini; log audit menampilkan `license.install`.
**Jika gagal:** TS-22, TS-23. Permintaan aktivasi juga tersedia melalui `GET /api/system/license/activation`.
**Pembatalan / rollback:** tidak berlaku.
**Sumber:** `api/app/offline/service.py` (`activation`, `activation_request`), `api/app/routers/offline.py` (`license_activation`), `api/app/offline/licensekey.py`, `web/src/features/licensing/ActivationPanel.tsx`, `docs/licensing.md` (§8.2)

#### P-LIC-03 Aktivasi daring

**Siapa:** Admin (`system:manage`).
**Kapan:** lisensi yang memerlukan aktivasi telah dipasang, dan instalasi boleh menghubungi vendor.
**Sebelum memulai:**
- `RS_UPDATE_SERVER_URL` diisi dengan alamat `https://` milik vendor dan `RS_AIR_GAPPED` tidak bernilai `true` (tidak demikian pada file Coolify dan file air-gapped bawaan: TS-26).
- Kontainer `api` dapat menjangkau alamat tersebut melalui HTTPS.
- Lisensi sudah dipasang (P-LIC-01).

**Langkah:**

1. Buka **System → Licensing & Offline**. Di panel **Activate**, pilih **Activate online** (Aktifkan secara daring). RiftScope mendaftarkan instalasi ini ke Update Server (pendaftaran ini memakai satu kuota instalasi milik lisensi) dan memasang lisensi terikat yang dikembalikan server, setelah diverifikasi secara lokal. Yang dikirim adalah lisensi, ID instalasi dan versi RiftScope; tidak ada informasi tentang target, pemindaian, atau temuan.

**Verifikasi:** lisensi menampilkan **Licensed** dan **Bound to** instalasi ini; log audit menampilkan `license.activate_online`.
**Jika gagal:** pesan galat tampil di bawah tombol; lihat TS-24.
**Pembatalan / rollback:** tidak berlaku. Untuk membebaskan kuota instalasi, minta vendor melepaskan pendaftarannya.
**Sumber:** `api/app/offline/online.py` (`activate`, `register`, `_refusal`), `api/app/routers/offline.py` (`activate_license_online`), `web/src/features/licensing/ActivationPanel.tsx`

### 7.4 Perpanjangan dan kedaluwarsa

Yang terjadi ketika masa lisensi akan habis:

| Kapan | Yang Anda lihat | Yang berubah |
|---|---|---|
| Aktivasi tertunda, sisa 7 hari atau kurang | Banner: "The <edition> license is not activated: <n> days left, then RiftScope runs as Community." | Belum ada |
| Setelah tanggal kedaluwarsa, masih dalam masa tenggang | **Grace period**; banner "The <edition> license has expired: <n> days of grace left, then RiftScope runs as Community." | Belum ada |
| Setelah masa tenggang | **Expired**; banner "The license has expired: running as Community." | Fitur dan batas Community berlaku untuk pekerjaan baru. Pengguna, target, token, kanal notifikasi dan data yang sudah ada tetap ada; penambahan di luar batas Community ditolak. |
| Setelah tanggal akhir pembaruan (`updates.until`, atau tanggal kedaluwarsa jika lisensi tidak memilikinya) | **Updates until** sudah lewat | Definisi membeku: rilis yang lebih baru ditolak, rilis yang sudah terpasang tetap digunakan (§8.1). |

#### P-LIC-04 Memperpanjang lisensi

**Siapa:** Admin (`system:manage`).
**Kapan:** sebelum tanggal kedaluwarsa atau tanggal akhir pembaruan.
**Sebelum memulai:** vendor telah menerbitkan perpanjangannya.

**Langkah:**

1. Jika vendor mengirim file atau kunci, pasang (P-LIC-01). Untuk instalasi yang diaktifkan secara luring, vendor mengirim kunci aktivasi baru, yang dipasang dengan cara yang sama.
2. Jika instalasi memakai Update Server, Anda dapat memilih **Check for updates** (Periksa pembaruan) (P-DEF-01) sebagai gantinya: pemeriksaan meminta lisensi lagi dan memasang lisensi yang telah diperpanjang. Cara ini hanya berfungsi selama lisensi saat ini masih valid atau dalam masa tenggang; begitu RiftScope berjalan sebagai Community, pemeriksaan ditolak (karena memerlukan `content.updates`) dan perpanjangan harus dipasang sebagai file atau kunci.

**Verifikasi:** **Expires** dan **Updates until** menampilkan tanggal baru dan keadaannya **Licensed**. Setelah pemeriksaan, panel menampilkan "The vendor's current license for this installation arrived with the check and was installed."
**Jika gagal:** TS-22 (lisensi yang lebih lama ditolak), TS-31 (pemeriksaan gagal).
**Pembatalan / rollback:** tidak berlaku.
**Sumber:** `api/app/offline/service.py` (`install_license`), `api/app/offline/updates.py`, `api/app/entitlements.py` (`current`), `web/src/features/licensing/notice.ts` (`licenseNotice`), `web/src/features/system/OfflinePage.tsx`, `docs/licensing.md` (§5, §8.2)

## 8. Definisi dan pembaruan konten

### 8.1 Konsep

Definisi (konten pemindaian) adalah konten deteksi milik vendor, yang dikirim sebagai paket definisi bertanda tangan. Setiap paket memiliki versi, nomor urut rilis dan tanda tangan digitalnya sendiri, serta dipasang atau ditolak secara mandiri.

| Paket | Judul di **Licensing & Offline** | Menjadi | Tampil di |
|---|---|---|---|
| `cve-db` | CVE database | Umpan CVE yang dicocokkan oleh pemeriksaan banner dan analisis pustaka APK | **Licensing & Offline** |
| `nuclei-templates` | Nuclei templates | Template Nuclei, kecuali ada direktori yang di-mount atau unggahan yang sedang dipakai | **Scan configuration → Nuclei templates** |
| `web-rules` | Web rules | Aturan dasar header keamanan | **Scan configuration → Header rules** |
| `probe-lists` | Probe lists | Daftar probe dasar | **Scan configuration → Probe lists** |
| `apk-rules` | APK rules | Judul, CWE dan kategori OWASP dari aturan APK yang disebutkannya | **Scan configuration → APK rules** |

Update Server juga menerbitkan `remediation-kb` dan `taxonomy`; build ini tidak membacanya dan menolaknya sebagai `unsupported`. Jika tidak ada paket yang terpasang, yang berlaku adalah aturan yang tertanam dalam kode. Perubahan yang dibuat operator sendiri pada aturan header tetap berlaku di atas pembaruan vendor; field yang diubah oleh keduanya ditandai **Vendor changed since your override**.

**Dua cara pengiriman, satu jalur pemasangan.** Definisi datang sebagai file bundel yang Anda impor (berfungsi pada instalasi air-gapped, §8.3) atau secara daring (online) dari Update Server milik vendor (§8.2). Keduanya berakhir pada pemeriksaan per paket yang sama.

**Dua format bundel.** Bundel paket (v2) membawa paket definisi dan daftar rilis yang ditarik vendor; bundel ini dibuat untuk satu lisensi dan hanya dapat dipasang di bawah lisensi tersebut. Bundel v1 (`manifest.json`, `manifest.sig`, `content/`) membawa umpan CVE dan template Nuclei dalam satu versi dan dipasang utuh atau tidak sama sekali.

**Hak penggunaan dan keadaan beku.** Mengimpor atau memeriksa pembaruan memerlukan lisensi dengan `content.updates` (Standard atau lebih tinggi). Bundel atau paket yang dirilis setelah tanggal akhir pembaruan lisensi (`updates.until`, atau tanggal kedaluwarsanya) ditolak dengan kode `entitlement`. Kedua tanggal ditandatangani vendor, sehingga jam sistem tidak berperan. Ketika langganan pembaruan telah berakhir, definisi menjadi beku: semua yang terpasang tetap digunakan dan tidak pernah dihapus, dan hanya rilis dari sebelum tanggal akhir yang masih dapat dipasang. Aplikasi web tidak memiliki label "frozen" (OI-15); Anda mengenali keadaan ini dari **Updates until** yang sudah lewat, dari penolakan yang menyebut berakhirnya langganan pembaruan, dan, setelah pemeriksaan daring, dari catatan "The update subscription ended on <date>: only releases from before then are offered. Renew it to receive newer definitions."

Mode pembaruan (hanya daring; diatur di bawah **Definition packages**):

| Mode | Yang diminta RiftScope dari Update Server |
|---|---|
| **Off** | Tidak ada. Definisi datang sebagai file bundel; **Check for updates** (Periksa pembaruan) tidak ditawarkan. |
| **Manual** | Pemeriksaan ketika administrator menekan **Check for updates**. Ini nilai bawaan (default). |
| **Automatic** | Hal di atas, ditambah pemeriksaan yang sama setiap 6 jam secara bawaan (1 sampai 168 jam), tanpa diminta siapa pun. |

Instalasi yang air-gapped atau tidak memiliki `RS_UPDATE_SERVER_URL` selalu **Off** apa pun pilihannya, dan **Automatic** tidak dapat diaktifkan di sana. Hanya satu pemeriksaan berjalan pada satu waktu per penerapan (deployment), dan pemasangan paket dari impor v2 maupun dari pemeriksaan berjalan satu per satu (dengan kunci basis data).

**Sumber:** `api/app/offline/packages.py` (`SUPPORTED`, `TITLES`, `_install_one`, `import_file`), `api/app/offline/service.py` (`assert_content_entitled`), `api/app/offline/agent.py` (`MODES`, `DEFAULT_INTERVAL_HOURS`, `forced_off`, `configure`), `web/src/features/system/OfflinePage.tsx`, `deploy/README.md` (§6)

### 8.2 Pembaruan daring

Sebuah pemeriksaan, manual maupun otomatis: mendaftarkan instalasi jika belum memiliki token instans (memakai satu kuota instalasi milik lisensi); meminta lisensi lagi, sehingga perpanjangan tiba tanpa file; mengambil katalog bertanda tangan berisi apa yang boleh diterima oleh lisensi, kanal dan versi RiftScope ini, termasuk rilis yang ditarik; menerapkan penarikan; mengunduh yang baru, dengan setiap file dicocokkan terhadap ukuran dan hash dalam katalog; memasang setiap paket dengan semua pemeriksaan yang sama seperti impor; lalu melaporkan versi yang terpasang dan kode penolakan. Katalog harus terverifikasi terhadap kunci vendor tepercaya dan menyebut lisensi serta instalasi ini. Permintaan membawa lisensi (saat mendaftar), ID instalasi beserta tokennya, versi RiftScope, versi paket yang terpasang, kode penolakan, dan keterangan apakah pemeriksaan berjalan otomatis; permintaan tidak pernah membawa target, host, pemindaian, temuan, atau pengguna. Pembaruan yang gagal atau ditolak tidak mengubah apa pun yang sedang digunakan.

Pemeriksaan otomatis berjalan di proses yang mengeksekusi pemindaian (`worker` pada file root, `api` pada file lainnya), pada tick jadwal (`RS_SCHEDULE_TICK_SECONDS`). Pemeriksaan berikutnya menyusul satu interval setelah pemeriksaan yang berhasil (plus atau minus sepersepuluhnya); setelah kegagalan, 5 menit, lalu berlipat dua hingga satu hari (plus atau minus seperlimanya), dan tidak pernah lebih cepat daripada `Retry-After` dari server. Pemeriksaan otomatis tidak menyebut pengguna di log audit: detailnya berisi `trigger: automatic` dan `enabled_by`, yaitu administrator yang terakhir mengubah pengaturan pembaruan. Jika pemeriksaan yang sudah jatuh tempo belum diambil selama 15 menit, halaman menyatakan bahwa pemeriksaan itu terlambat (TS-32).

#### P-DEF-01 Memeriksa pembaruan

**Siapa:** Admin (`system:manage`).
**Kapan:** untuk mengambil definisi baru atau lisensi yang telah diperpanjang sesuai kebutuhan.
**Sebelum memulai:** `RS_UPDATE_SERVER_URL` sudah diisi dan `RS_AIR_GAPPED` tidak bernilai `true` (TS-26); mode pembaruan adalah **Manual** atau **Automatic**; lisensi mencakup `content.updates`; `api` dapat menjangkau Update Server melalui HTTPS.

**Langkah:**

1. Buka **System → Licensing & Offline**.
2. Di panel **Definition packages**, pilih **Check for updates** dan tunggu selama tombol menampilkan **Checking…**.

**Verifikasi:** panel mencantumkan setiap paket dengan **installed**, **already installed**, **refused** beserta alasannya, atau **not read yet** (paket yang tidak dibaca oleh build ini), serta "Last checked … by an administrator" beserta hasilnya; log audit menampilkan `definitions.check` dan `definitions.install` atau `definitions.reject` per paket.
**Jika gagal:** TS-31.
**Pembatalan / rollback:** lihat §8.4; rilis yang lebih baru tidak dapat digantikan oleh rilis yang lebih lama.
**Sumber:** `api/app/routers/offline.py` (`check_for_updates`), `api/app/offline/updates.py`, `api/app/offline/agent.py` (`check`, `audit_results`), `web/src/features/system/OfflinePage.tsx` (`CheckForUpdatesButton`, `LastCheck`)

#### P-DEF-02 Memilih mode pembaruan

**Siapa:** Admin (`system:manage`).
**Kapan:** untuk berhenti menghubungi Update Server, atau untuk membiarkan RiftScope memeriksa sendiri.
**Sebelum memulai:** untuk **Automatic**: lisensi dengan `content.updates`, `RS_UPDATE_SERVER_URL` diisi, instalasi tidak air-gapped, dan HTTPS keluar dari eksekutor pemindaian (pada file root, `worker`).

**Langkah:**

1. Buka **System → Licensing & Offline**, panel **Definition packages**, kontrol **How definitions are checked for**.
2. Pilih **Off**, **Manual** atau **Automatic**. Untuk **Automatic**, baca dialog **Switch on automatic updates?** lalu pilih **Switch on**.
3. Untuk **Automatic**, pilih interval di bawah **Hours between automatic checks** (1, 3, 6, 12 atau 24 jam; API menerima 1 sampai 168).

**Verifikasi:** notifikasi "Automatic updates are on" (atau "Updates are checked for when you ask", atau "Checking for updates is off"); untuk **Automatic**, "Next check …" muncul dan pemeriksaan pertama dimulai dalam satu menit; log audit menampilkan `updates.settings` dengan nilai sebelum dan sesudah.
**Jika gagal:** `Not changed` beserta alasannya; lihat TS-26 (tidak ada Update Server, atau instalasi air-gapped) dan TS-28 (lisensi tidak mencakup pembaruan definisi).
**Pembatalan / rollback:** pilih mode sebelumnya.
**Sumber:** `api/app/routers/offline.py` (`set_update_settings`, `update_status`), `api/app/offline/agent.py` (`configure`, `SettingsRefused`), `web/src/features/system/OfflinePage.tsx` (`UpdateSettings`)

### 8.3 Bundel luring

Bundel v1 diperiksa tanda tangan digitalnya terhadap kunci vendor tepercaya (sebelum apa pun dibongkar), versi skemanya harus didukung, versinya harus lebih baru daripada yang terpasang (tanpa downgrade), ukuran dan hash setiap file dicocokkan dengan manifest bertanda tangan, dan hak penggunaan lisensinya diperiksa. Untuk bundel v2, lisensi harus mencakup pembaruan definisi, dan indeks bertanda tangan milik bundel harus terverifikasi dan menyebut lisensi yang berlaku; lalu setiap paket diperiksa secara mandiri dan ditolak, dengan rilis yang sedang digunakan tetap dipertahankan, karena `unsupported`, `signature`, `hash`, `revoked`, `engine`, `entitlement`, `downgrade`, `schema` atau `validation`. Konten yang telah terverifikasi ditulis ke volume konten.

#### P-DEF-03 Mengimpor bundel

**Siapa:** Admin (`system:manage`).
**Kapan:** vendor mengirim bundel (`.riftbundle`), pada instalasi air-gapped dan setiap kali Anda tidak menggunakan pembaruan daring.
**Sebelum memulai:** lisensi dengan `content.updates` (Standard atau lebih tinggi); untuk bundel v2, lisensi yang menjadi tujuan pembuatan bundel sudah terpasang; ruang kosong yang cukup di direktori sementara kontainer `api` dan di volume konten (ukuran bundel dapat mencapai 2 GB).

**Langkah:**

1. Buka **System → Licensing & Offline**. Di panel **Bundles**, pilih **Import bundle** (Impor bundel).
2. Pilih file `.riftbundle`. Tombol menampilkan **Uploading <n> of <m> MB (<p>%)** selama file dikirim per bagian, lalu **Verifying and importing…**.

**Verifikasi:** untuk bundel v2, **Definition packages** menampilkan "Last import · built for <license ID>" dan setiap paket sebagai **installed**, **already installed**, **refused** beserta alasannya, atau **not read yet**; untuk bundel v1, **Bundles** mencantumkan versinya sebagai versi yang aktif. Log audit menampilkan `definitions.install`, `definitions.reject` atau `definitions.revoked` per paket (v2), atau `bundle.import` (v1).
**Jika gagal:** notifikasi "Rejected" beserta alasannya; lihat TS-27 sampai TS-30.
**Pembatalan / rollback:** lihat §8.4.

Melalui API, bundel hingga 512 MB dapat dikirim utuh (bundel yang lebih besar harus dikirim per bagian, seperti yang dilakukan aplikasi web): `curl -fsS -b rs-cookies -H 'X-RiftScope-CSRF: 1' -F "file=@<bundle>.riftbundle" <base-url>/api/system/bundles`, setelah masuk seperti ditunjukkan dalam P-LIC-01.

**Sumber:** `api/app/routers/offline.py` (`import_bundle`, `_import_any`), `api/app/offline/bundle.py` (`verify`), `api/app/offline/packages.py`, `api/app/offline/service.py` (`import_bundle_file`), `api/app/uploads.py`, `deploy/nginx.conf`, `web/src/features/system/OfflinePage.tsx` (`ImportBundleButton`)

### 8.4 Pencabutan dan rollback

Vendor dapat menarik (mencabut) sebuah rilis. Daftar rilis yang ditarik dibawa dalam bundel v2 (sebuah bundel boleh hanya membawa daftar tersebut tanpa paket) dan dalam katalog daring. Ketika daftar itu tiba:

- rilis yang ditarik dan sedang digunakan digantikan oleh rilis terbaru paket tersebut yang masih disimpan (empat rilis terakhir disimpan di disk), atau oleh aturan bawaan;
- rilis yang ditarik diingat, termasuk yang tidak pernah terpasang di sini, sehingga bundel yang lebih lama tidak dapat memasangnya di kemudian hari;
- rilis yang ditarik tidak dihitung sebagai "pernah terpasang sebelumnya", sehingga ketika vendor menarik rilis terbaru, rilis sebelumnya dapat dipasang;
- file v1 yang rilis asalnya belakangan diketahui RiftScope telah ditarik tidak lagi digunakan.

Tidak ada rollback (pengembalian ke versi sebelumnya) secara manual. Impor dan pemeriksaan menolak apa pun yang lebih lama daripada yang pernah terpasang (`downgrade`). Untuk kembali dari rilis yang bermasalah, minta vendor menariknya. Memulihkan cadangan (§9.5) juga mengembalikan definisi, bersama semua catatan lainnya, ke keadaan saat cadangan dibuat.

#### P-DEF-04 Menerapkan penarikan dari vendor

**Siapa:** Admin (`system:manage`).
**Kapan:** vendor mengumumkan bahwa sebuah rilis ditarik.
**Sebelum memulai:** bundel baru dari vendor (bisa hanya berisi daftar penarikan), atau pembaruan daring yang sudah disiapkan.

**Langkah:**

1. Impor bundel dari vendor (P-DEF-03), atau pilih **Check for updates** (P-DEF-01).

**Verifikasi:** **Definition packages** menampilkan rilis yang ditarik sebagai **withdrawn** dan rilis yang kini **in use** (atau tidak ada, artinya aturan bawaan yang berlaku); log audit menampilkan `definitions.revoked` jika rilis yang ditarik sedang digunakan; **Scan configuration** menyebut rilis asal setiap bagian.
**Jika gagal:** TS-27, TS-30, TS-31.
**Pembatalan / rollback:** tidak berlaku: rilis yang ditarik tidak akan pernah dapat dipasang lagi.
**Sumber:** `api/app/offline/packages.py` (`_withdraw`, `withdraw`, `apply`, `_standing`, `KEEP_RELEASES`), `api/app/offline/service.py`, `api/app/offline/agent.py`, `deploy/README.md` (§6)

## 9. Operasional

### 9.1 Kesehatan dan pemantauan

| Apa | Cara | Jawaban sehat | Siapa yang boleh memanggil |
|---|---|---|---|
| API dan basis data | `GET /api/health` | `200` dengan `{"status":"ok"}`. Endpoint ini menjalankan `SELECT 1`, sehingga gagal selama basis data tidak dapat dijangkau. Endpoint ini tidak pernah menunggu di antrean permintaan. | Siapa saja |
| Kesehatan kontainer | `docker compose ps` | `db` sehat (`pg_isready`); pada Coolify, `api` juga sehat (`curl` ke `/api/health`) | Administrator host |
| Pemindaian | `GET /api/system/scan-monitor?strict=true` | `200`. Dengan `strict=true`, endpoint menjawab `503` selama ada peringatan tingkat bahaya: tidak ada eksekutor untuk pemindaian yang menunggu, atau eksekutor hilang sementara masih memegang pemindaian. Data yang sama tampil sebagai panel status di **Assess → Scans**. | `scans:run`, dengan token API |
| Lisensi | `GET /api/system/entitlements` | `state` bernilai `valid`; pantau `days_to_expiry`, `grace_days_left`, `updates_until` | Setiap pengguna staf |
| Pembaruan definisi | `GET /api/system/definitions/updates` | `last_outcome` bernilai `ok`; `overdue` bernilai `false` | Admin |
| Rantai audit | `GET /api/audit/verify` | `{"ok": true, …}`. Endpoint ini menghitung ulang seluruh rantai: sekitar 0,45 detik CPU per 20.000 entri dalam uji beban. | `audit:read` |
| Notifikasi | **System → Notifications**, **Recent deliveries** | Tidak ada pengiriman yang gagal | Admin |

#### P-OPS-01 Menyiapkan pemantauan

**Siapa:** administrator host.
**Kapan:** setelah instalasi.
**Sebelum memulai:** sistem pemantauan yang dapat membuat permintaan HTTPS ke `<base-url>`; token API hanya-baca (P-USR-07; token API memerlukan edisi Standard atau lebih tinggi) milik akun yang memiliki izin (permission) yang diperlukan pemeriksaan (`scans:run` untuk monitor pemindaian; peran apa pun kecuali client viewer untuk pemeriksaan lisensi).

**Langkah:**

1. Tambahkan pemeriksaan tanpa autentikasi: `curl -fsS <base-url>/api/health`.
2. Tambahkan pemeriksaan pemindaian: `curl -fsS -H "Authorization: Bearer <token>" "<base-url>/api/system/scan-monitor?strict=true"`. Picu peringatan untuk setiap jawaban selain `200`.
3. Tambahkan pemeriksaan lisensi harian: `curl -fsS -H "Authorization: Bearer <token>" <base-url>/api/system/entitlements`. Picu peringatan bila `state` tidak bernilai `valid` atau `days_to_expiry` turun di bawah tenggat perpanjangan Anda.
4. Pantau restart kontainer di host, misalnya dengan `docker compose ps` dalam pemantauan host Anda.

**Verifikasi:** setiap pemeriksaan mengembalikan `200` dan sistem pemantauan Anda mencatatnya.
**Jika gagal:** `401` berarti token tidak valid, kedaluwarsa atau dicabut (P-USR-08); `403` berarti pemilik token tidak memiliki izin tersebut.
**Pembatalan / rollback:** hapus pemeriksaan dan cabut tokennya.
**Sumber:** `api/app/routers/health.py`, `api/app/admission.py` (`EXEMPT_PATHS`), `api/app/routers/system.py` (`scan_monitor`), `api/app/scanning/monitor.py` (`snapshot`), `api/app/routers/offline.py` (`get_entitlements`, `update_status`), `api/app/routers/audit.py` (`verify_audit`), `compose.yaml`, `deploy/docker-compose.coolify.yml`, `docs/load-test-2026-11-13.md` (§3.3)

### 9.2 Log

Setiap layanan menulis ke standard output dan standard error. Baca dengan `docker compose logs <service>` (tambahkan `-f` untuk mengikuti, `--since 1h` untuk membatasi). `api` dan `worker` menulis baris uvicorn dan baris aplikasi (logger `riftscope` beserta turunannya, misalnya `riftscope.worker`, `riftscope.seed`, `riftscope.notify`, `riftscope.updates`, `riftscope.definitions`, `riftscope.sweep`); `web` menulis baris akses dan galat nginx.

| Baris log | Layanan | Arti |
|---|---|---|
| `Seeded admin <email> with generated password: <password>` | `api` | Start pertama tanpa `RS_ADMIN_PASSWORD` yang dapat dipakai (§4.4) |
| `RS_ADMIN_PASSWORD is a placeholder or shorter than 12 characters; it was not used and a password was generated instead` | `api` | TS-13 |
| `Admin already present; nothing to seed` | `api` | Setiap start berikutnya |
| `scan worker '<id>' started (poll <n>s, schedules every <n>s)` | `worker` | Worker sedang berjalan |
| `marked <n> scan(s) interrupted by the last shutdown as failed` | `worker`, atau `api` dalam mode embedded | Pemindaian yang masih berjalan saat penghentian terakhir telah ditutup |
| `signal <n>: stopping the scan worker` | `worker` | Penghentian (drain) dimulai |
| `the scan worker's loop ended on an error; draining` | `worker` | Worker keluar dengan status 1 dan dijalankan ulang oleh kebijakan restart-nya |
| `the scan executor loop of <owner> ended on an error; starting it again (restart <n>)` | `api` (embedded) | Eksekutor embedded memulai ulang dirinya sendiri |
| `executor <owner> is stopping with scans still running` | `worker` atau `api` | Penghentian tidak selesai dalam `RS_SCAN_SHUTDOWN_GRACE_SECONDS` |
| `startup sync skipped: <error>` | `api` | Basis data belum siap ketika hook start-up berjalan |

File compose tidak menetapkan opsi logging apa pun, sehingga nilai bawaan daemon Docker yang berlaku: konfigurasikan rotasi log di host (HC-22). Kata sandi administrator yang dihasilkan tetap ada di log kontainer `api` sampai kontainer itu dibuat ulang; ganti kata sandi tersebut saat masuk pertama kali. Detail audit mencatat bahwa kata sandi, rahasia atau token telah diatur atau diubah, tidak pernah nilainya, dan notifikasi membuang setiap field yang namanya menandakan kata sandi, token, cookie atau kredensial.

**Sumber:** `api/app/main.py` (`_startup_logging`, `_startup_sync`), `api/app/seed.py`, `api/app/worker.py`, `api/app/scanning/dispatch.py` (`_supervised`, `shutdown`), `api/app/notify.py` (`_scrub`), `api/app/routers/users.py`, `api/app/routers/targets.py`, `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`

### 9.3 Log audit

Log audit bersifat berantai hash dan hanya-tambah (append-only): hash setiap entri mencakup isinya dan hash entri sebelumnya, dan trigger basis data menolak `UPDATE`, `DELETE` dan `TRUNCATE` pada tabelnya. **Govern → Audit log** (`audit:read`: Admin, Lead) menampilkan **Chain intact** atau **Broken at #<id>** beserta jumlah entri, dan **Re-verify** menghitung ulang rantai. Entri menyebut pelaku berdasarkan email; tindakan tanpa pelaku manusia (pemeriksaan definisi otomatis, pemeliharaan saat start-up) memiliki pelaku kosong. Alamat klien disimpan bersama setiap entri tetapi tidak dikembalikan oleh API audit.

Tindakan administrator yang layak ditinjau: `auth.lockout`, `auth.login_failed`, `user.create`, `user.role_change`, `user.organization_change`, `user.deactivate`, `user.delete`, `user.sso_link`, `api_token.create`, `api_token.revoke`, `license.install`, `license.activate_online`, `bundle.import`, `definitions.install`, `definitions.reject`, `definitions.revoked`, `updates.settings`, `killswitch.engage`, `killswitch.resume`, `scan_settings.update`, `scan_config.import`, `scan_config.revert`, `notification_channel.create`, `notification_channel.update`, `notification_channel.delete`, `project.delete`, `project.destructive_authorize`.

Trigger tersebut dapat dihapus oleh siapa pun yang memegang kredensial pemilik basis data, yang di setiap file compose adalah kredensial superuser PostgreSQL, dan rantainya tidak memakai kunci rahasia (OI-16). Simpan salinan log di luar host.

#### P-OPS-02 Meninjau dan mengarsipkan log audit

**Siapa:** Admin atau Lead (`audit:read`); petugas keamanan.
**Kapan:** setiap minggu, dan setelah setiap insiden.
**Sebelum memulai:** untuk pengarsipan, token API hanya-baca milik akun dengan `audit:read`.

**Langkah:**

1. Buka **Govern → Audit log**. Periksa **Chain intact** lalu pilih **Re-verify**.
2. Gunakan **Filter by action**, **Filter by actor** dan **Filter by time** untuk meninjau tindakan yang tercantum di atas sejak tinjauan terakhir.
3. Arsipkan salinan di luar host. Ambil 500 entri terbaru, lalu mundur per halaman menggunakan `id` terkecil dari halaman sebelumnya:

   ```bash
   curl -fsS -H "Authorization: Bearer <token>" "<base-url>/api/audit?limit=500" > audit-0001.json
   curl -fsS -H "Authorization: Bearer <token>" "<base-url>/api/audit?limit=500&before_id=<smallest-id-in-previous-page>" > audit-0002.json
   curl -fsS -H "Authorization: Bearer <token>" "<base-url>/api/audit/verify" > audit-verify.json
   ```

**Verifikasi:** rantai utuh dan jumlah entri hanya bertambah sejak tinjauan terakhir.
**Jika gagal:** TS-43.
**Pembatalan / rollback:** tidak berlaku.
**Sumber:** `api/app/audit.py` (`record`, `verify_chain`), `api/app/routers/audit.py`, `api/app/schemas.py` (`AuditLogOut`), `api/alembic/versions/0002_phase1_engagement_authorization_core.py` (trigger), `web/src/features/audit/AuditPage.tsx`, `docs/review-2026-11-12.md`

### 9.4 Pencadangan

| Item | Mengapa penting | Cara menyimpannya |
|---|---|---|
| Basis data PostgreSQL | Semua catatan: pengguna, proyek, temuan, log audit, dokumen yang diunggah, laporan yang dihasilkan, catatan lisensi, ID instalasi, tanggal tertinggi yang pernah tercatat oleh jam sistem, dan rahasia yang terenkripsi | `pg_dump` (langkah 3) |
| `RS_SECRET_KEY` | Kredensial target yang tersimpan, rahasia penandatanganan webhook, token pelacak isu dan token Update Server dienkripsi dengan kunci yang diturunkan darinya (HKDF-SHA256, lalu Fernet), dan sesi ditandatangani dengannya. Jika dipulihkan dengan kunci lain, rahasia tersebut tidak dapat didekripsi dan setiap sesi menjadi tidak valid. | Salinan file env, disimpan terpisah dari cadangan basis data (langkah 6) |
| Volume konten (`content-data` pada file root, `offline-data` pada file lainnya) | Paket definisi dan konten bundel yang diimpor, template Nuclei yang diunggah | `tar` (langkah 4) |
| `compose.site.yaml`, kunci publik vendor, file dan kunci lisensi | Membangun ulang konfigurasi yang sama | Salinan (langkah 6) |

File compose tidak mendefinisikan volume lain. MobSF tidak memiliki volume: RiftScope menghapus setiap pemindaian dari MobSF setelah laporannya dibaca (kecuali `RS_MOBSF_KEEP_SCANS=true`), dan apa yang disimpannya hilang ketika kontainernya dibuat ulang.

#### P-OPS-03 Mencadangkan RiftScope

**Siapa:** administrator host.
**Kapan:** setiap hari atau sesuai kebijakan Anda, sebelum setiap pemutakhiran (upgrade), dan sebelum merotasi `RS_SECRET_KEY`.
**Sebelum memulai:** ruang disk kosong untuk dump dan arsip; alat enkripsi (misalnya `gpg`) dan penyimpanan di luar host.

**Langkah (`compose.yaml` di root):**

1. Catat jumlah entri yang tampil di samping **Chain intact** pada **Govern → Audit log**.

   > **Peringatan:** Menghentikan `api` dan `worker` mengakhiri pemindaian yang sedang dijalankannya (pemindaian tersebut ditandai terinterupsi). Lakukan ketika tidak ada pemindaian yang berjalan.

2. Hentikan aplikasi, dengan basis data tetap berjalan: `docker compose stop worker api web`.
3. Buat dump basis data: `docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > riftscope-db-<date>.dump`.
4. Arsipkan volume konten: `docker compose run --rm --no-deps -T api tar -C /data/offline -czf - . > riftscope-content-<date>.tgz`.
5. Jalankan kembali: `docker compose up -d`.
6. Salin `.env` (dan `compose.site.yaml`) ke penyimpanan rahasia yang terpisah dari penyimpanan cadangan.
7. Periksa file-filenya: `docker compose exec -T db pg_restore --list < riftscope-db-<date>.dump > /dev/null` tidak boleh mencetak galat, demikian pula `tar -tzf riftscope-content-<date>.tgz > /dev/null`.
8. Enkripsi dan pindahkan ke luar host: `gpg --symmetric --cipher-algo AES256 riftscope-db-<date>.dump` dan hal yang sama untuk arsip; pindahkan file `.gpg` ke luar host dan hapus file yang tidak terenkripsi.

**Jalur air-gapped:** langkah yang sama dengan `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml` sebagai ganti `docker compose`, langkah 2 menjadi `… stop api web` (tidak ada worker), dan `deploy/offline.env` pada langkah 6.

**Coolify:** di host Coolify, cari nama kontainer dengan `docker ps --format '{{.Names}}'`, lalu jalankan `docker exec <db-container> sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > riftscope-db-<date>.dump` dan `docker exec <api-container> tar -C /data/offline -czf - . > riftscope-content-<date>.tgz` selama aplikasi berjalan (hindari impor dan unggahan selama itu), dan catat nilai `SERVICE_*` dari Coolify.

**Verifikasi:** langkah 7 tidak melaporkan galat, dan file terenkripsi tersimpan di luar host. Uji pemulihan secara berkala di host lain (P-OPS-04, AC-AM-06).
**Jika gagal:** jika langkah 3 tidak dapat terhubung, jalankan basis data dengan `docker compose up -d db`. Jika aplikasi tidak kembali berjalan setelah langkah 5, lihat `docker compose logs api`.
**Pembatalan / rollback:** tidak berlaku: pencadangan tidak mengubah apa pun. Jalankan `docker compose up -d` jika layanan tetap berhenti.
**Sumber:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `api/app/crypto.py`, `api/app/security.py`, `api/app/models.py`, `api/app/offline/packages.py`, `api/app/scanning/nuclei.py`

### 9.5 Pemulihan

Pemulihan mengembalikan basis data dan volume konten pada rilis RiftScope yang sama, dengan `RS_SECRET_KEY` yang sama. ID instalasi merupakan bagian dari basis data, sehingga lisensi yang terikat ke instalasi tetap berfungsi di host baru; jangan menjalankan instalasi lama dan instalasi baru secara bersamaan.

#### P-OPS-04 Memulihkan dari cadangan

**Siapa:** administrator host.
**Kapan:** setelah kehilangan data, untuk pindah ke host baru, atau dalam latihan pemulihan (AC-AM-06).
**Sebelum memulai:**
- Dump dan arsip yang telah didekripsi dari P-OPS-03, serta file env dengan `RS_SECRET_KEY` yang sama seperti saat cadangan dibuat (dan `compose.site.yaml` jika Anda menggunakannya).
- Rilis yang sama dengan rilis cadangan, sudah dibangun (`docker compose build`) atau dimuat. Lakukan pemutakhiran hanya setelah pemulihan (§9.6).

**Langkah (`compose.yaml` di root):**

1. Kembalikan `.env` (dan `compose.site.yaml`), lalu `chmod 600 .env`.

   > **Peringatan:** Langkah berikutnya menghapus basis data dan konten instalasi ini yang ada saat ini.

2. Hentikan aplikasi jika sedang berjalan: `docker compose stop worker api web`.
3. Jalankan basis data: `docker compose up -d db`.
4. Buat ulang basis data kosong: `docker compose exec -T db sh -c 'dropdb -U "$POSTGRES_USER" --if-exists "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'`.
5. Pulihkan dump: `docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --exit-on-error' < riftscope-db-<date>.dump`.
6. Pulihkan konten: `docker compose run --rm --no-deps -T api sh -c 'find /data/offline -mindepth 1 -delete && tar -C /data/offline -xzf -' < riftscope-content-<date>.tgz`.
7. Jalankan semuanya: `docker compose up -d`. `api` menerapkan migrasi (tidak ada pada rilis yang sama) dan seed tidak membuat apa pun, karena sudah ada Admin.
8. Periksa bahwa rahasia yang tersimpan dapat didekripsi dengan kunci ini:

   ```bash
   docker compose exec -T api python - <<'EOF'
   from sqlalchemy import select

   from app import crypto
   from app.db import get_sessionmaker
   from app.models import NotificationChannel, SystemState, Target, TrackerConnection

   CHECKS = [
       ("target credentials", Target.base_url, Target.auth_secret_enc),
       ("notification signing secrets", NotificationChannel.name, NotificationChannel.secret_enc),
       ("issue-tracker tokens", TrackerConnection.project_id, TrackerConnection.secret_enc),
       ("Update Server instance token", SystemState.id, SystemState.update_token_enc),
   ]
   with get_sessionmaker()() as db:
       for label, name, column in CHECKS:
           ok, bad = 0, []
           for key, blob in db.execute(select(name, column).where(column.is_not(None))):
               try:
                   crypto.decrypt_bytes(bytes(blob))
                   ok += 1
               except crypto.SecretDecryptError:
                   bad.append(str(key))
           print(f"{label}: {ok} decrypt, {len(bad)} do not", *bad)
   EOF
   ```

   Setiap baris harus berakhir dengan `0 do not`. Skrip ini hanya membaca; skrip mencetak target, kanal atau proyek mana yang menyimpan rahasia yang tidak dapat didekripsi, dan tidak pernah mencetak rahasianya.
9. Masuk dengan akun yang sudah ada (bukan akun yang baru dibuat oleh seed).
10. Buka **Govern → Audit log**: halaman menampilkan **Chain intact** dan setidaknya jumlah entri yang dicatat pada P-OPS-03 langkah 1.
11. Buka **System → Licensing & Offline**: **Installation ID** sama dengan yang Anda catat (P-INS-06), keadaan lisensi sama seperti sebelumnya, dan **Definition packages** mencantumkan rilis yang sedang digunakan.

**Jalur air-gapped:** langkah yang sama dengan `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml` sebagai ganti `docker compose`, `deploy/offline.env` pada langkah 1, dan langkah 2 menjadi `… stop api web`.

**Verifikasi:** langkah 8 sampai 11 memberikan hasil yang dijelaskan, dan P-INS-06 lulus.
**Jika gagal:** galat `pg_restore` biasanya berarti basis data tidak kosong (ulangi langkah 4) atau dump rusak (periksa seperti pada P-OPS-03 langkah 7); `api` yang keluar karena galat migrasi pada langkah 7 berarti cadangan berasal dari rilis lain; baris dengan jumlah `do not` di atas nol berarti `RS_SECRET_KEY` berbeda (TS-39); **Broken at #** berarti basis data tersebut bukan basis data yang dicadangkan (TS-43).
**Pembatalan / rollback:** ulangi dari langkah 2 dengan cadangan lain.
**Sumber:** `api/app/crypto.py`, `api/app/models.py` (`Target`, `NotificationChannel`, `TrackerConnection`, `SystemState`), `api/app/db.py`, `api/app/offline/service.py` (`installation_id`), `api/app/seed.py`, `api/Dockerfile`, `deploy/Dockerfile.api`, `compose.yaml`, `deploy/docker-compose.offline.yml`

### 9.6 Pemutakhiran

**Cara migrasi berjalan.** Perintah start kontainer `api` adalah `alembic upgrade head`, lalu `python -m app.seed`, lalu server. Karena itu migrasi berjalan otomatis setiap kali `api` start, sebelum layanan itu melayani apa pun; jika migrasi gagal, `api` keluar dan tidak melayani apa pun. Pada image air-gapped dan Coolify, sebuah entrypoint (`deploy/api-entrypoint.sh`) berjalan sebelum perintah tersebut: entrypoint ini menyerahkan volume konten kepada pengguna layanan `riftscope` (uid 10001), sehingga volume yang dibuat oleh image lama yang berjalan sebagai root tidak memerlukan langkah manual, lalu melepaskan hak akses root untuk semua yang berjalan sesudahnya. Worker tidak pernah menjalankan migrasi: jika worker start sebelum `api` selesai, worker gagal pada skema lama dan dijalankan ulang oleh kebijakan restart-nya. Untuk melihat revisi skema, jalankan `docker compose exec api alembic current`; pada build yang didokumentasikan, hasilnya berakhir dengan `0040 (head)`. Migrasi tidak dibalik secara otomatis. Rollback yang didukung adalah memulihkan cadangan yang dibuat sebelum pemutakhiran, pada rilis lama.

Pemindaian yang sedang berjalan berakhir ketika `api` dan `worker` di-restart (pemindaian tersebut ditandai terinterupsi), jadi lakukan pemutakhiran ketika tidak ada pemindaian yang berjalan.

#### P-OPS-05 Memutakhirkan instalasi Compose

**Siapa:** administrator host.
**Kapan:** rilis baru tersedia.
**Sebelum memulai:** baca catatan rilis; periksa di **Assess → Scans** bahwa tidak ada pemindaian yang berjalan; rencanakan jendela pemeliharaan.

**Langkah:**

1. Cadangkan (P-OPS-03).
2. Ambil dan checkout rilis baru: `git fetch`, lalu `git checkout <new-release-commit>`. `.env` dan `compose.site.yaml` Anda tidak dilacak oleh git dan tetap seperti semula.
3. Tinjau pengaturan yang berubah: `git diff <old-commit> <new-release-commit> -- .env.example compose.yaml`, lalu perbarui `.env` atau `compose.site.yaml`.
4. Bangun image: `docker compose build`.
5. Jalankan: `docker compose up -d`. Compose membuat ulang kontainer yang berubah; `api` memigrasikan basis data sebelum melayani.
6. Tunggu sampai `curl -fsS http://localhost:8080/api/health` mencetak `{"status":"ok"}`, lalu jalankan `docker compose exec api alembic current`.
7. Jalankan pemeriksaan pascainstalasi (P-INS-06).

**Verifikasi:** `alembic current` berakhir dengan `(head)`; P-INS-06 lulus.
**Jika gagal:** baca `docker compose logs api`. Migrasi yang gagal membuat `api` berhenti; lakukan rollback.
**Pembatalan / rollback:** `git checkout <old-commit>`, `docker compose build`, lalu pulihkan cadangan dari langkah 1 (P-OPS-04).
**Sumber:** `api/Dockerfile` (`CMD`), `deploy/api-entrypoint.sh`, `api/alembic/env.py`, `api/alembic.ini`, `api/alembic/versions/0040_review_flow.py`, `compose.yaml` (komentar pada `worker`), `deploy/README.md` (*Running scans in a separate worker*)

#### P-OPS-06 Memutakhirkan instalasi air-gapped

**Siapa:** administrator host build dan administrator host air-gapped.
**Kapan:** rilis baru tersedia.
**Sebelum memulai:** simpan arsip image dan direktori `deploy/` dari rilis sebelumnya sampai pemutakhiran terverifikasi; periksa bahwa tidak ada pemindaian yang berjalan.

**Langkah:**

1. Di host build yang terhubung ke internet, jalankan P-INS-03 pada commit rilis baru.
2. Di host air-gapped, cadangkan (P-OPS-03, jalur air-gapped).
3. Ganti direktori `deploy/` dengan yang baru, dengan tetap mempertahankan `deploy/offline.env` Anda. Bandingkan `deploy/offline.env.example` dengan file Anda dan tambahkan pengaturan baru.
4. Muat image baru: `docker load < riftscope-images.tar.gz`. Image ini menggantikan tag `riftscope/api:offline` dan `riftscope/web:offline`.
5. Jalankan: `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml up -d`.
6. Jalankan `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml exec api alembic current`, lalu P-INS-06.

**Verifikasi:** `alembic current` berakhir dengan `(head)`; P-INS-06 lulus.
**Jika gagal:** baca log `api`; lakukan rollback.
**Pembatalan / rollback:** muat arsip rilis sebelumnya, kembalikan direktori `deploy/` sebelumnya, lalu pulihkan cadangan dari langkah 2 (P-OPS-04).
**Sumber:** `deploy/README.md` (§2, §4), `deploy/docker-compose.offline.yml`, `deploy/Dockerfile.api` (`ENTRYPOINT`, `CMD`), `deploy/api-entrypoint.sh`

#### P-OPS-07 Memutakhirkan di Coolify

**Siapa:** administrator Coolify.
**Kapan:** rilis baru tersedia.
**Sebelum memulai:** periksa bahwa tidak ada pemindaian yang berjalan.

**Langkah:**

1. Cadangkan (P-OPS-03, Coolify).
2. Arahkan resource ke commit rilis baru (atau perbarui branch yang di-deploy) lalu deploy ulang. Terapkan kembali baris yang Anda tambahkan ke `deploy/docker-compose.coolify.yml` (P-INS-02, langkah 3 dan 4).
3. Tunggu sampai Coolify melaporkan `api` sehat, lalu jalankan P-INS-06.

**Verifikasi:** `api` sehat dan P-INS-06 lulus.
**Jika gagal:** baca log `api` di Coolify; lakukan rollback.
**Pembatalan / rollback:** deploy ulang commit sebelumnya, lalu pulihkan cadangan dari langkah 1.
**Sumber:** `deploy/docker-compose.coolify.yml`, `deploy/Dockerfile.api`, `deploy/api-entrypoint.sh`

### 9.7 Merotasi rahasia dan kunci

| Rahasia | Akibat jika diubah | Cara |
|---|---|---|
| `RS_SECRET_KEY` | Setiap sesi milik setiap pengguna berakhir, dan proses masuk SSO yang sedang berlangsung gagal. Kredensial target yang tersimpan, rahasia penandatanganan webhook dan token pelacak isu tidak dapat lagi didekripsi dan harus dimasukkan ulang; tidak ada alat enkripsi ulang (OI-10). Token instans Update Server hilang, sehingga panggilan daring berikutnya mendaftar ulang dan dapat ditolak sampai vendor melepaskan pendaftaran lama. Cadangan yang dibuat sebelum perubahan memerlukan kunci lama. Token API, kata sandi, lisensi dan rantai audit tidak terpengaruh. | P-KEY-01 |
| Kata sandi basis data | `api`, `worker` dan PostgreSQL harus memakai nilai yang sama; PostgreSQL mempertahankan kata sandi lama sampai kata sandi itu diubah di dalam PostgreSQL | P-KEY-02 |
| `RS_MOBSF_API_KEY` | `api`, `worker` dan `mobsf` mengambilnya dari satu variabel; analisis mendalam yang sedang berada di tahap MobSF selama perubahan akan gagal | P-KEY-03 |
| Kunci publik vendor | Lisensi dan bundel yang ditandatangani dengan kunci yang tidak tepercaya ditolak | P-KEY-04 |
| `RS_OIDC_CLIENT_SECRET` | Proses masuk SSO gagal sampai RiftScope dan penyedia identitas memakai nilai yang sama; sesi tidak terpengaruh | Ubah di penyedia identitas, lalu atur dan terapkan (P-CFG-01) |
| `RS_SMTP_PASSWORD`, `RS_AI_API_KEY` | Pengiriman email atau panggilan model gagal sampai kedua pihak memakai nilai yang sama | Atur dan terapkan (P-CFG-01) |
| Rahasia penandatanganan webhook | Penerima harus menerima tanda tangan yang baru | **System → Notifications**, sunting kanal, **Signing secret** |
| Token pelacak isu | Sinkronisasi gagal sampai token diganti | Koneksi pelacak isu milik proyek (RS-UM) |
| Token API | — | Cabut lalu buat baru (P-USR-08, P-USR-07) |
| Kata sandi pengguna | Sesi lain milik pengguna tersebut berakhir | **Account menu** → **Change password** |
| Sertifikat TLS | — | Di proxy TLS Anda |

Pada Coolify, `SERVICE_PASSWORD_64_SECRETKEY` adalah `RS_SECRET_KEY` dan `SERVICE_PASSWORD_POSTGRES` adalah kata sandi basis data: mengubahnya di Coolify menimbulkan akibat di atas.

#### P-KEY-01 Merotasi RS_SECRET_KEY

**Siapa:** administrator host, bersama pemilik kredensial yang tersimpan.
**Kapan:** kunci mungkin telah terekspos, atau kebijakan Anda mewajibkan rotasi.
**Sebelum memulai:**
- Cadangkan (P-OPS-03) dan simpan kunci lama untuk cadangan tersebut di penyimpanan rahasia Anda, terpisah dari cadangan itu sendiri: hanya kunci itulah yang dapat memulihkannya.
- Kumpulkan kredensial target, rahasia penandatanganan webhook dan token pelacak isu yang akan Anda masukkan ulang.
- Jika instalasi memakai Update Server, minta vendor melepaskan pendaftaran instalasi ini.

**Langkah:**

1. Daftar apa saja yang perlu dimasukkan ulang: jalankan pemeriksaan pada P-OPS-04 langkah 8 dan catat jumlahnya.
2. Buat kunci baru: `openssl rand -hex 32`.
3. Ganti `RS_SECRET_KEY` di `.env` (pada jalur air-gapped, di `deploy/offline.env`; pada Coolify, `SERVICE_PASSWORD_64_SECRETKEY`).
4. Terapkan: `docker compose up -d` (air-gapped: dengan awalan `--env-file`; Coolify: deploy ulang). Pada file root, ini membuat ulang `api` dan `worker`, yang memakai variabel yang sama.
5. Masuk kembali; setiap pengguna harus melakukannya.
6. Jalankan pemeriksaan lagi: kini pemeriksaan menyebut setiap target (berdasarkan URL dasarnya), kanal notifikasi dan proyek yang rahasianya tidak lagi dapat didekripsi. Masukkan ulang kredensial target tersebut (RS-UM), rahasia penandatanganan webhook (**System → Notifications**) dan token pelacak isu.
7. Jika Anda memakai Update Server, pilih **Check for updates** (P-DEF-01). Jika jawabannya menyatakan bahwa instalasi sudah terdaftar, minta vendor melepaskannya lalu coba lagi (TS-24).

**Verifikasi:** pemeriksaan dari langkah 1 mencetak `0 do not` di setiap baris; P-INS-06 lulus.
**Jika gagal:** TS-39.
**Pembatalan / rollback:** kembalikan kunci lama lalu terapkan. Rahasia yang disimpan sebelum perubahan dapat didekripsi lagi; apa pun yang dimasukkan dengan kunci baru harus dimasukkan ulang.
**Sumber:** `api/app/crypto.py`, `api/app/security.py`, `api/app/main.py` (`SessionMiddleware`), `api/app/offline/online.py` (`_stored_token`, `_refusal`), `api/app/target_auth.py`, `api/app/notify.py` (`channel_secret`), `api/app/trackers/service.py` (`client_for`), `api/app/api_tokens.py`

#### P-KEY-02 Merotasi kata sandi basis data

**Siapa:** administrator host.
**Kapan:** kata sandi mungkin telah terekspos, atau kebijakan Anda mewajibkan rotasi.
**Sebelum memulai:** cadangkan (P-OPS-03). Buat kata sandi baru dengan `openssl rand -hex 24`.

**Langkah (`compose.yaml` di root):**

1. Buka shell basis data: `docker compose exec db psql -U riftscope -d riftscope`.
2. Pada prompt `psql`, jalankan `\password riftscope`, masukkan kata sandi baru dua kali, lalu `\q`.
3. Atur `RS_DB_PASSWORD` di `.env` ke kata sandi baru.
4. Terapkan: `docker compose up -d`. Compose membuat ulang `db`, `api` dan `worker`; volume data tetap ada.

**Jalur air-gapped:** sama, dengan awalan `--env-file` dan `POSTGRES_PASSWORD` di `deploy/offline.env`. **Coolify:** ubah kata sandi di dalam PostgreSQL untuk pengguna yang disebut oleh `SERVICE_USER_POSTGRES` (`docker exec -it <db-container> psql -U <user> -d riftscope`, lalu `\password <user>`), kemudian ubah `SERVICE_PASSWORD_POSTGRES` di Coolify dan deploy ulang.

**Verifikasi:** `curl -fsS http://localhost:8080/api/health` mencetak `{"status":"ok"}`, dan `docker compose logs api` tidak menampilkan galat autentikasi.
**Jika gagal:** TS-12.
**Pembatalan / rollback:** atur kembali kata sandi lama dengan `\password`, kembalikan nilai lama di `.env`, lalu terapkan.
**Sumber:** `compose.yaml` (`db`, `RS_DATABASE_URL`), `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`

#### P-KEY-03 Merotasi kunci API MobSF

**Siapa:** administrator host.
**Kapan:** kunci mungkin telah terekspos, atau kebijakan Anda mewajibkan rotasi.
**Sebelum memulai:** sebaiknya tidak ada analisis mendalam APK yang sedang berjalan.

**Langkah:**

1. Buat kunci baru: `openssl rand -hex 32`, lalu atur sebagai `RS_MOBSF_API_KEY` di `.env`.
2. Terapkan: `docker compose up -d`. Compose membuat ulang `api`, `worker` dan `mobsf`.

**Verifikasi:** **System → Scan configuration → APK rules**, panel **Deep analysis**, menampilkan **MobSF** **ready**.
**Jika gagal:** TS-35.
**Pembatalan / rollback:** kembalikan nilai lama lalu terapkan.
**Sumber:** `compose.yaml` (`mobsf`, `api`, `worker`), `api/app/apk/mobsf.py`

#### P-KEY-04 Memercayai kunci publik vendor yang baru

**Siapa:** administrator host, atas instruksi vendor.
**Kapan:** vendor merotasi kunci penandatanganannya, atau menambahkan kunci penandatanganan konten tersendiri.
**Sebelum memulai:** kunci publik baru dari vendor yang diterima melalui saluran tepercaya, beserta ID kuncinya.

**Langkah:**

1. Jika kunci tertanam dalam image Anda: dapatkan atau bangun rilis yang berisi kunci lama dan kunci baru di bawah `api/vendor-keys/`, lalu pasang (P-OPS-05 atau P-OPS-06).
2. Jika Anda memakai `RS_VENDOR_PUBLIC_KEY`: isi dengan kedua blok PEM, satu setelah yang lain, lalu terapkan (P-CFG-01).
3. Setelah setiap lisensi dan bundel yang Anda andalkan ditandatangani dengan kunci baru, hapus kunci lama dengan cara yang sama.

**Verifikasi:** **System → Licensing & Offline**, panel **Vendor signing key**, mencantumkan ID kunci yang Anda harapkan.
**Jika gagal:** TS-05 (nilai rusak), TS-22 dan TS-27 (tanda tangan ditolak).
**Pembatalan / rollback:** kembalikan kumpulan kunci sebelumnya.
**Sumber:** `api/app/offline/trust.py` (`trusted`, `MAX_KEYS`), `api/vendor-keys/README.md`, `deploy/README.md` (§6, §8)

### 9.8 Kapasitas dan penyetelan

| Gejala | Penyebab | Yang harus dilakukan |
|---|---|---|
| Pengguna mendapat `503` dengan `The server is busy. Try again in a moment.` | Jumlah permintaan melebihi `RS_MAX_CONCURRENT_REQUESTS` lebih lama daripada `RS_REQUEST_QUEUE_SECONDS` | Tambah kapasitas API (satu proses memakai satu core); setel dengan P-CFG-09 |
| Monitor pemindaian: `The oldest approved scan has waited … for a free slot (… of … running)` | Semua slot pemindaian terpakai | Naikkan **Max concurrent scans** (Scan configuration → Engine) dalam batas `concurrent_scans` lisensi, dan tambahkan sumber daya eksekutor |
| Unggahan APK dijawab `Other APKs are being analysed right now. Try again in a minute.` | Dua analisis sudah berjalan di proses API ini | Tunggu lalu coba lagi |
| Laporan dan proses masuk lambat | Rendering PDF dan hashing Argon2 berat bagi CPU dan memori | Dalam uji beban, laporan teknis berisi 400 temuan memerlukan 9 detik (PDF) jika sendirian, dan tiga laporan sekaligus memakai sekitar 3 GB; satu proses masuk memakan sekitar 0,17 detik dari satu core. Beri `api` core kedua (§3.1). |
| Halaman **Audit log** lambat | Rantai diverifikasi ulang pada setiap kunjungan | Wajar; waktunya bertambah seiring pertumbuhan log |

Setiap proses memiliki pool basis data sendiri; jaga totalnya di bawah `max_connections` PostgreSQL (§5.8). Setelah perbaikan dalam uji beban, satu proses API melayani 300 pengguna serentak dengan p95 0,7 detik pada satu core; di atas itu, diperlukan lebih banyak proses API (OI-14).

**Sumber:** `api/app/admission.py`, `api/app/scanning/monitor.py`, `api/app/routers/apk.py`, `api/app/entitlements.py` (`concurrency_cap`), `docs/load-test-2026-11-13.md` (§3.3, §8)

### 9.9 Penonaktifan

#### P-OPS-08 Menonaktifkan instalasi

**Siapa:** administrator host dan Admin RiftScope.
**Kapan:** instalasi dipensiunkan.
**Sebelum memulai:** sepakati masa retensi laporan, temuan dan log audit dengan pemilik data.

**Langkah:**

1. Unduh laporan yang harus Anda simpan, arsipkan log audit (P-OPS-02), dan buat cadangan terakhir (P-OPS-03). Simpan `RS_SECRET_KEY` yang sesuai selama Anda menyimpan cadangan tersebut.
2. Jika instalasi didaftarkan secara daring, minta vendor melepaskan pendaftarannya, sehingga satu kuota instalasi milik lisensi menjadi bebas.
3. Nonaktifkan klien RiftScope di penyedia identitas Anda dan cabut token API yang masih dipegang oleh pipeline.

   > **Peringatan:** Langkah berikutnya menghapus setiap catatan dan seluruh konten yang diimpor pada instalasi ini.

4. Hapus kontainer, volume dan image yang dibangun: `docker compose down -v --rmi local` (air-gapped: `docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml down -v --rmi all`).
5. Hapus secara aman file env, `compose.site.yaml` dan salinan lokal file lisensi. Musnahkan cadangan beserta kuncinya pada akhir masa retensi.

**Verifikasi:** `docker ps -a` dan `docker volume ls` tidak menampilkan kontainer atau volume RiftScope.
**Jika gagal:** hapus volume yang tersisa berdasarkan namanya dengan `docker volume rm <volume>`.
**Pembatalan / rollback:** sebelum langkah 4, tidak ada yang hilang. Setelahnya, hanya cadangan terakhir (beserta kuncinya) yang dapat mengembalikan instalasi (P-OPS-04).
**Sumber:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `api/app/offline/online.py`

## 10. Daftar periksa penguatan keamanan

Kerjakan daftar ini setelah instalasi dan setelah setiap pemutakhiran. Perintah memakai bentuk `compose.yaml` di root; pada jalur Coolify dan air-gapped, eksekutor pemindaian adalah `api`, bukan `worker`.

| HC-NN | Item | Alasan | Cara memverifikasi |
|---|---|---|---|
| HC-01 | Jalankan dalam mode produksi (`RS_ENV=production`) | Mode pengembangan menerima kunci sesi yang lemah, kunci vendor pengembangan, dan Update Server dengan `http://` | `docker compose exec api printenv RS_ENV` mencetak `production` |
| HC-02 | Gunakan `RS_SECRET_KEY` yang dihasilkan secara acak, unik untuk instalasi ini, dan disimpan terpisah dari cadangan | Kunci ini menandatangani setiap sesi dan melindungi kredensial yang tersimpan | `grep -c '^RS_SECRET_KEY=change-me' .env` mencetak `0`; dalam produksi API menolak kunci yang kurang dari 32 karakter; kunci berada di vault Anda, bukan di samping cadangan |
| HC-03 | Gunakan kata sandi basis data yang kuat dan pastikan PostgreSQL tidak dapat dijangkau dari luar | Basis data menyimpan setiap catatan, dan penggunanya adalah superuser PostgreSQL (OI-16) | `grep -c '^RS_DB_PASSWORD=riftscope$' .env` mencetak `0`; `docker compose ps db` tidak menampilkan port yang dipublikasikan, atau hanya `127.0.0.1:5432` |
| HC-04 | Batasi lalu lintas keluar pemindaian dengan firewall host | Nuclei dan ZAP adalah program pihak ketiga; proxy ruang lingkup ditegakkan di dalam RiftScope, sedangkan firewall host tidak bergantung padanya. Izinkan eksekutor hanya menjangkau target yang telah diotorisasi (dan Update Server, jika pembaruan otomatis aktif) | `docker compose exec worker curl -sS -m 5 -o /dev/null https://<host-outside-every-scope>` gagal, sementara target yang telah diotorisasi tetap dapat dijangkau |
| HC-05 | Tempatkan MobSF di jaringan yang terisolasi | MobSF tidak berada di belakang proxy ruang lingkup dan menghubungi host yang disebut oleh aplikasi | `docker network inspect riftscope_mobsf --format '{{.Internal}}'` mencetak `true`; `docker compose exec mobsf printenv MOBSF_DOMAIN_MALWARE_SCAN` mencetak `0`; pada platform yang memasang jaringannya sendiri (seperti Coolify), `docker inspect` terhadap kontainer MobSF hanya menampilkan jaringan internal |
| HC-06 | Pastikan jaringan `data` pada instalasi air-gapped tetap internal | PostgreSQL tidak boleh memiliki rute ke luar host | `docker network ls` mencantumkan jaringan `data` milik proyek; `docker network inspect <project>_data --format '{{.Internal}}'` mencetak `true` |
| HC-07 | Gunakan kunci API MobSF yang dihasilkan secara acak | Siapa pun yang menjangkau MobSF dengan kunci tersebut dapat menggunakannya, dan placeholder dari file contoh diterima (OI-26) | `grep -c '^RS_MOBSF_API_KEY=change-me' .env` mencetak `0` |
| HC-08 | Terminasi TLS, dengan `RS_PUBLIC_URL` pada `https://` dan cookie yang aman | Cookie sesi dan kata sandi melintasi jaringan | P-INS-06 baris 2 dan 4 (`True`); browser menampilkan `rs_session` sebagai `Secure`; `RS_COOKIE_SECURE` kosong atau `true` |
| HC-09 | Hanya percayai kunci publik vendor produksi, sebaiknya yang tertanam dalam image | Kunci yang dapat dikonfigurasi memungkinkan instalasi menandatangani lisensinya sendiri; separuh privat kunci pengembangan bersifat publik | **Vendor signing key** menampilkan "Built into this build. Configuration cannot replace it." dan tidak ada peringatan tentang kunci **development**; `RS_TRUST_DEV_VENDOR_KEY` bernilai `false` |
| HC-10 | Gunakan single sign-on (SSO) dengan autentikasi multifaktor di penyedia identitas, lalu matikan proses masuk dengan kata sandi | Siklus hidup akun terpusat dan autentikasi yang lebih kuat | Halaman masuk hanya menampilkan **Continue with <name>** (P-CFG-05); `RS_OIDC_DEFAULT_ROLE` bukan `Admin`; `RS_OIDC_AUTO_PROVISION` bernilai `false` kecuali memang disengaja |
| HC-11 | Jaga agar akun administrator sedikit, bernama, dan mutakhir | Admin dapat melakukan segalanya, dan tidak ada kata sandi yang dapat direset (OI-08) | Setidaknya dua Admin bernama dan tidak ada akun bersama di **Govern → Users**; kata sandi hasil seed telah diganti (`user.password_change`); `RS_ADMIN_PASSWORD` kosong di file env; pegawai yang sudah keluar berstatus **Disabled** |
| HC-12 | Jaga agar token API sedikit, berumur pendek, dan hanya-baca bila memungkinkan | Token bertindak sebagai pemiliknya | **Account menu → API tokens → Other users' tokens**: setiap token memiliki tujuan yang diketahui, token pemantauan bersifat hanya-baca, token yang tidak dipakai telah dicabut |
| HC-13 | Enkripsi cadangan, simpan di luar host, dan simpan `RS_SECRET_KEY` secara terpisah | Cadangan berisi setiap temuan dan rahasia yang terenkripsi; dengan kuncinya, semuanya dapat dibaca | File cadangan terenkripsi dan berada di luar host; kunci berada di vault terpisah; latihan pemulihan telah lulus (AC-AM-06) |
| HC-14 | Tinjau log audit setiap minggu dan arsipkan di luar host | Mendeteksi penyalahgunaan; superuser basis data dapat mengubah tabelnya | Catatan P-OPS-02 tersedia; **Chain intact**; file arsip tersedia |
| HC-15 | Jaga agar definisi tetap mutakhir | Umpan CVE dan template yang usang melewatkan masalah yang sudah diketahui | **Updates until** masih di masa depan; pemeriksaan atau impor terakhir masih baru; tidak ada peringatan keterlambatan |
| HC-16 | Jaga RiftScope pada rilis terkini | Perbaikan hanya sampai kepada Anda melalui pemutakhiran | Rilis yang digunakan adalah rilis terbaru dari vendor; `alembic current` berakhir dengan `(head)` |
| HC-17 | Lindungi file env dan akses Docker | File env menyimpan rahasia; siapa pun yang dapat menjalankan Docker dapat membacanya beserta basis data | `stat -c '%a' .env` mencetak `600`; hanya administrator yang dapat menggunakan Docker di host |
| HC-18 | Jaga agar pengaman lalu lintas keluar untuk webhook dan Jira tetap ketat | Mencegah permintaan ke layanan internal (SSRF) | `docker compose exec api printenv RS_NOTIFY_ALLOW_HTTP RS_NOTIFY_ALLOW_PRIVATE` mencetak `false` dua kali |
| HC-19 | Simpan kode dan data di dalam instalasi kecuali memang disengaja | Model yang di-hosting pihak lain menerima prompt | `RS_AI_MODE` bernilai `heuristic`, `self_hosted` atau `disabled`; `RS_APK_REVIEW_HOSTED` bernilai `false`; `RS_AI_REDACT_PII` bernilai `true` |
| HC-20 | Bangun image dari checkout yang bersih, dan pin image pihak ketiga | Build `deploy/` tidak memiliki `.dockerignore`, sehingga `api/.env` akan ikut masuk ke image (OI-24); `mobsf:latest` berubah tanpa pemberitahuan (OI-21) | `git status --short --ignored -- api` tidak mencetak apa pun sebelum build; `compose.site.yaml` Anda menyebut image MobSF berdasarkan digest |
| HC-21 | Jaga agar jam host tetap benar | Kedaluwarsa lisensi memakai tanggal terakhir yang pernah terlihat; jam yang terlanjur dimajukan tidak dapat dibatalkan | Host menyinkronkan waktu; **Licensing & Offline** tidak menampilkan catatan tentang jam |
| HC-22 | Rotasi dan lindungi log kontainer | Secara bawaan log tumbuh tanpa batas dan menyimpan kata sandi administrator yang dihasilkan pada start pertama | Daemon Docker memiliki rotasi log yang terkonfigurasi; setelah masuk pertama kali, `docker compose up -d --force-recreate api` memulai log baru |
| HC-23 | Ekspos hanya `web`, melalui TLS, dan tambahkan HSTS di proxy | Permukaan serangan yang lebih kecil; nginx bawaan tidak mengirim header HSTS | `docker compose ps` menampilkan port yang dipublikasikan hanya untuk `web` (dan tidak ada, atau hanya `127.0.0.1:5432`, untuk `db`); `curl -sI <base-url>/ \| grep -i strict-transport-security` mencetak header tersebut |

**Sumber:** `api/app/config.py`, `api/app/offline/trust.py`, `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.offline.yml`, `deploy/nginx.conf`, `deploy/README.md` (*Network posture*), `deploy/Dockerfile.api`, `api/.dockerignore`, `api/app/seed.py`, `api/app/offline/service.py` (`observe_date`), `api/app/audit.py`, `docs/review-2026-11-12.md`

## 11. Pemecahan masalah

Baca log terlebih dahulu: `docker compose logs api`, `docker compose logs worker` (tambahkan awalan `--env-file … -f …` pada jalur air-gapped). Pesan di bawah dikutip persis seperti yang ditulis oleh kode; `<…>` menandai nilai yang diisi saat runtime.

### 11.1 Start-up dan konfigurasi

#### TS-01 Compose menolak memulai: variabel wajib tidak ada

**Gejala:** `docker compose up` berhenti sebelum membuat kontainer dengan galat interpolasi yang diakhiri `set RS_SECRET_KEY in .env` atau `set RS_MOBSF_API_KEY in .env (openssl rand -hex 32)`. Pada Coolify, setelah layanan `mobsf` dibuka dari komentar (P-INS-02, langkah 4), deployment tanpa kunci tersebut berhenti dengan cara yang sama dengan `set RS_MOBSF_API_KEY in Coolify`.
**Penyebab:** `compose.yaml` di root mewajibkan kedua variabel tersebut; layanan opsional `mobsf` di file Coolify mewajibkan `RS_MOBSF_API_KEY`.
**Solusi:** atur keduanya di `.env`, masing-masing dari `openssl rand -hex 32`, lalu jalankan perintahnya lagi. Pada Coolify, atur `RS_MOBSF_API_KEY` di variabel lingkungan resource lalu deploy ulang.
**Sumber:** `compose.yaml`, `deploy/docker-compose.coolify.yml`

#### TS-02 api atau worker berhenti: kunci rahasia masih berupa placeholder

**Gejala:** log menampilkan `RS_SECRET_KEY is still the placeholder from the example file. Generate one with: openssl rand -hex 32` dan kontainer keluar (kontainer dengan kebijakan restart, seperti worker, atau `api` pada file air-gapped, berulang kali di-restart).
**Penyebab:** nilainya diawali `change-me`, seperti di `.env.example` dan `deploy/offline.env.example`. Nilai ini ditolak di setiap mode.
**Solusi:** atur kunci dari `openssl rand -hex 32` lalu terapkan (P-CFG-01).
**Sumber:** `api/app/config.py` (`secret_key_problem`), `api/app/main.py` (`create_app`), `api/app/worker.py` (`main`)

#### TS-03 api atau worker berhenti: kunci rahasia harus diatur di luar mode pengembangan

**Gejala:** `RS_SECRET_KEY must be set outside development. Generate one with: openssl rand -hex 32`.
**Penyebab:** mode produksi, dan kunci diawali `dev-`. Ini termasuk nilai bawaan dalam kode, `dev-insecure-change-me`, yang dipakai ketika variabel tidak ada (misalnya, tidak tercantum di `deploy/offline.env`).
**Solusi:** atur kunci yang dihasilkan secara acak lalu terapkan.
**Sumber:** `api/app/config.py` (`secret_key_problem`), `api/tests/test_startup_guards.py`

#### TS-04 api atau worker berhenti: kunci rahasia terlalu pendek

**Gejala:** `RS_SECRET_KEY must be at least 32 characters. Generate one with: openssl rand -hex 32`.
**Penyebab:** mode produksi dan kunci kurang dari 32 karakter, termasuk nilai kosong.
**Solusi:** atur kunci dari `openssl rand -hex 32` (64 karakter) lalu terapkan.
**Sumber:** `api/app/config.py` (`MIN_SECRET_KEY_LENGTH`, `secret_key_problem`), `api/tests/test_startup_guards.py`

#### TS-05 api berhenti: nilai kunci vendor tidak berisi kunci

**Gejala:** `RS_VENDOR_PUBLIC_KEY holds no Ed25519 public key (a full PEM block is needed)`.
**Penyebab:** `RS_VENDOR_PUBLIC_KEY` diisi tetapi tidak berisi blok PEM Ed25519 yang valid: placeholder dari `deploy/offline.env.example`, kunci yang terpotong, atau pemisah baris yang hilang. Ini diperiksa di setiap mode, bahkan ketika kunci sudah tertanam dalam image.
**Solusi:** tempelkan PEM lengkap dalam tanda kutip ganda beserta pemisah barisnya, atau hapus variabel tersebut jika kunci sudah tertanam. Terapkan.
**Sumber:** `api/app/offline/trust.py` (`problem`), `deploy/offline.env.example`

#### TS-06 api berhenti: kunci vendor pengembangan dalam produksi

**Gejala:** `RS_TRUST_DEV_VENDOR_KEY is for development only; unset it`, atau `RS_VENDOR_PUBLIC_KEY is the development key, whose private half is public; set it to the vendor's key, or leave it unset to run as Community`.
**Penyebab:** mode produksi dengan kunci pengembangan yang diminta atau dikonfigurasi. Separuh privatnya ada di repositori, sehingga siapa pun dapat menandatangani lisensi dengannya.
**Solusi:** atur `RS_TRUST_DEV_VENDOR_KEY=false` dan ganti `RS_VENDOR_PUBLIC_KEY` dengan kunci vendor Anda (atau kosongkan untuk berjalan sebagai Community). Terapkan.
**Sumber:** `api/app/offline/trust.py` (`problem`), `api/tests/test_startup_guards.py`

#### TS-07 api berhenti: alamat Update Server bukan https

**Gejala:** `RS_UPDATE_SERVER_URL must be an https:// address`.
**Penyebab:** nilainya tidak diawali `https://` (`http://` hanya diterima dalam mode pengembangan).
**Solusi:** gunakan alamat `https://` milik vendor, atau kosongkan variabel tersebut. Terapkan.
**Sumber:** `api/app/offline/online.py` (`problem`), `api/app/main.py`

#### TS-08 api berhenti: batas permintaan tidak sesuai dengan pool koneksi

**Gejala:** `RS_MAX_CONCURRENT_REQUESTS (<n>) must be smaller than RS_DB_POOL_SIZE + RS_DB_MAX_OVERFLOW (<m>)`.
**Penyebab:** batas admisi tidak lebih kecil daripada jumlah koneksi yang boleh dibuka oleh satu proses.
**Solusi:** turunkan `RS_MAX_CONCURRENT_REQUESTS` atau naikkan pengaturan pool (P-CFG-09).
**Sumber:** `api/app/config.py` (`capacity_problem`), `api/app/main.py`

#### TS-09 Eksekutor pemindaian menolak start: grace dan timeout dalam urutan yang salah

**Gejala:** worker keluar, atau (dalam mode embedded) API gagal saat start-up, dengan salah satu pesan berikut:
- `RS_SCAN_SIGNAL_GRACE_SECONDS is 0 with RS_SCAN_WORKER=external: a worker that loses the database would go on scanning with nobody able to stop it. Set a grace smaller than RS_SCAN_EXECUTOR_TIMEOUT_SECONDS (<t>)`
- `RS_SCAN_SIGNAL_GRACE_SECONDS (<g>) must be smaller than RS_SCAN_EXECUTOR_TIMEOUT_SECONDS (<t>): a scan has to end itself before its executor is taken for lost, not after`, atau pesan yang sama yang diawali `5 polls of RS_SCAN_POLL_SECONDS (<p>), <s> seconds,` jika lima kali poll lebih lama daripada grace.

**Penyebab:** dengan nilai-nilai ini sebuah pemindaian dapat terus mengirim lalu lintas setelah barisnya ditutup.
**Solusi:** jaga `RS_SCAN_SIGNAL_GRACE_SECONDS` di atas 0 dan di bawah `RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`, dan lima kali `RS_SCAN_POLL_SECONDS` di bawah timeout tersebut.
**Sumber:** `api/app/config.py` (`scan_executor_problem`, `scan_signal_grace_effective`), `api/app/worker.py`, `api/app/scanning/dispatch.py` (`ExecutorLoop.start`)

#### TS-10 Worker menolak start: worker lain memakai ID-nya

**Gejala:** `Another scan worker is running as '<id>' (host <host>, pid <pid>). Two workers under one id close out each other's scans: give each its own RS_SCAN_WORKER_ID`.
**Penyebab:** worker kedua dijalankan dengan `RS_SCAN_WORKER_ID` yang sama selagi worker pertama masih melapor.
**Solusi:** beri setiap worker `RS_SCAN_WORKER_ID` sendiri, atau hentikan worker yang lain.
**Sumber:** `api/app/worker.py` (`other_worker_problem`)

#### TS-11 api atau worker berhenti dengan galat validasi pengaturan

**Gejala:** proses keluar saat start dengan galat validasi pydantic untuk `Settings` yang menyebut sebuah field (misalnya `zap_memory_mb` atau `scan_worker`), atau dengan galat saat mengurai nilai pengaturan berbentuk list atau map (`cors_origins`, `ai_minutes_saved`).
**Penyebab:** nilai di luar rentang dalam §5.2, nilai yang tidak diizinkan, boolean yang salah format, atau JSON yang tidak valid.
**Solusi:** perbaiki nilai yang disebut dalam galat lalu terapkan.
**Sumber:** `api/app/config.py` (batas `Field`, `Literal`, tipe data)

#### TS-12 api keluar sebelum melayani: koneksi basis data ditolak

**Gejala:** `docker compose logs api` menampilkan galat koneksi yang dimunculkan oleh `alembic upgrade head`, seperti pesan PostgreSQL `password authentication failed for user "riftscope"`; kontainer keluar (file root) atau di-restart (air-gapped).
**Penyebab:** kata sandi basis data di file env tidak lagi cocok dengan kata sandi yang disimpan PostgreSQL. Kata sandi itu berubah setelah volume dibuat; atau stack air-gapped pertama kali dijalankan tanpa `--env-file`, sehingga basis data dibuat dengan `riftscope` (OI-02); atau `db` tidak sehat.
**Solusi:** atur kata sandi di dalam PostgreSQL ke nilai yang ada di file env (P-KEY-02), atau kembalikan nilai sebelumnya. Periksa `docker compose logs db` jika basis data mati.
**Sumber:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `api/Dockerfile` (`CMD`), `deploy/Dockerfile.api` (`CMD`)

#### TS-13 Kata sandi administrator pertama bukan yang dikonfigurasi

**Gejala:** log `api` menampilkan `RS_ADMIN_PASSWORD is a placeholder or shorter than 12 characters; it was not used and a password was generated instead`; atau kata sandi yang dikonfigurasi ditolak; atau log menampilkan `Admin already present; nothing to seed`.
**Penyebab:** nilai yang tidak dapat dipakai membuat seed menghasilkan kata sandi; atau Admin sudah ada, sehingga perubahan pada `RS_ADMIN_EMAIL` dan `RS_ADMIN_PASSWORD` tidak berpengaruh.
**Solusi:** gunakan kata sandi dari baris log `Seeded admin <email> with generated password: <password>`. Jika log itu sudah hilang dan tidak ada administrator yang dapat masuk, produk tidak menyediakan cara pemulihan (OI-08): hubungi dukungan vendor.
**Sumber:** `api/app/seed.py`

### 11.2 Proses masuk dan akses

#### TS-14 Proses masuk gagal dengan "Invalid email or password"

**Gejala:** halaman masuk menampilkan `Invalid email or password`.
**Penyebab:** email atau kata sandi salah, akun dinonaktifkan, akun terkunci (setelah `RS_MAX_FAILED_LOGINS` kegagalan, selama `RS_LOCKOUT_MINUTES`), atau akun khusus SSO tanpa kata sandi. Semuanya sengaja terlihat sama.
**Solusi:** di **Govern → Users**, periksa akunnya (**Disabled**: aktifkan kembali; **Awaiting SSO** atau hanya lencana `sso`: gunakan **Continue with <name>**). Entri `auth.lockout` di log audit berarti penguncian akun berakhir setelah `RS_LOCKOUT_MINUTES`. Tidak ada reset kata sandi (OI-08).
**Sumber:** `api/app/routers/auth.py` (`login`, `_record_failed_login`)

#### TS-15 Masuk dengan kata sandi dinonaktifkan, atau tidak ada metode masuk yang ditawarkan

**Gejala:** `Password login is disabled`, atau halaman masuk menyatakan `No sign-in method is enabled. Contact an administrator.`
**Penyebab:** `RS_PASSWORD_LOGIN_ENABLED=false`, dan pada kasus kedua SSO juga belum dikonfigurasi.
**Solusi:** atur `RS_PASSWORD_LOGIN_ENABLED=true` lalu terapkan, atau konfigurasikan SSO (P-CFG-04).
**Sumber:** `api/app/routers/auth.py`, `web/src/features/auth/LoginPage.tsx`

#### TS-16 Tombol SSO tidak ada, atau "SSO is not configured"

**Gejala:** tidak ada tombol **Continue with <name>**; `/api/auth/oidc/login` menjawab `SSO is not configured`.
**Penyebab:** salah satu dari `RS_OIDC_ISSUER`, `RS_OIDC_CLIENT_ID`, `RS_OIDC_CLIENT_SECRET` kosong atau tidak sampai ke `api` (file Coolify tidak meneruskan satu pun: OI-04).
**Solusi:** atur ketiganya, pastikan dengan `docker compose exec api printenv RS_OIDC_ISSUER`, lalu terapkan.
**Sumber:** `api/app/config.py` (`oidc_enabled`), `api/app/routers/oidc.py`

#### TS-17 SSO kembali ke halaman masuk dengan galat

**Gejala:** halaman masuk menampilkan salah satu pesan di bawah; alamatnya membawa kode sebagai `?error=<code>`.
**Penyebab:** kondisi di kolom **Penyebab**.
**Solusi:** seperti di kolom **Solusi**.

| Kode | Pesan | Penyebab | Solusi |
|---|---|---|---|
| `sso_failed` | Single sign-on didn't complete. Try again. | Penyedia identitas menolak proses masuk atau pertukaran token: URI pengalihan tidak terdaftar sebagai `<RS_PUBLIC_URL>/api/auth/oidc/callback`, rahasia klien salah, atau cookie `rs_oidc` yang berlaku 10 menit hilang (misalnya cookie `Secure` melalui http). Penyedia identitas yang tidak dapat dijangkau `api` tidak ditampilkan dengan cara ini (OI-25) | Perbaiki pendaftaran klien atau `RS_OIDC_CLIENT_SECRET`, buka RiftScope melalui `RS_PUBLIC_URL` |
| `sso_invalid_token` | Single sign-on returned an invalid token. | Penyedia identitas tidak mengirim subject | Periksa konfigurasi klien di penyedia identitas |
| `sso_email_unverified` | Your identity provider hasn't verified your email address. | `email_verified` tidak bernilai true | Verifikasi alamat email di penyedia identitas |
| `sso_account_conflict` | This email is already linked to another SSO identity. | Akun tersebut tertaut ke identitas lain | Gunakan identitas yang tertaut, atau perbaiki identitas di penyedia identitas |
| `sso_not_provisioned` | Your SSO identity isn't provisioned in RiftScope. Ask an administrator to add you. | Tidak ada akun dengan email tersebut, dan auto-provisioning mati, tidak dilisensikan atau diatur ke `ClientViewer`, atau token tidak membawa email | Buat akunnya (P-USR-01) |
| `sso_seat_limit` | Every tester seat of this RiftScope license is taken. Ask an administrator to free one or add seats. | Auto-provisioning ke peran yang memakai seat, padahal tidak ada seat yang kosong | Bebaskan seat atau tambah lisensi (TS-21) |
| `account_disabled` | This account has been disabled. | Akun dinonaktifkan | Aktifkan kembali (P-USR-03) |

**Sumber:** `api/app/routers/oidc.py` (`resolve_sso_user`, `oidc_callback`), `web/src/features/auth/LoginPage.tsx`

#### TS-18 Pengguna SSO baru mendapat Internal Server Error

**Gejala:** proses masuk SSO pertama dari pengguna yang belum memiliki akun berakhir dengan Internal Server Error dari `/api/auth/oidc/callback`; pengguna yang sudah ada dapat masuk seperti biasa.
**Penyebab:** auto-provisioning aktif dan `RS_OIDC_DEFAULT_ROLE` bukan persis salah satu dari `Admin`, `Lead`, `Tester`, `Developer`, `ClientViewer` (huruf besar-kecil berpengaruh). Nilai ini tidak diperiksa saat start (OI-20).
**Solusi:** perbaiki `RS_OIDC_DEFAULT_ROLE` (biasanya `Developer`) lalu terapkan.
**Sumber:** `api/app/routers/oidc.py` (`resolve_sso_user`), `api/app/rbac.py` (`Role`)

#### TS-19 Langsung keluar setelah masuk, atau "Session is no longer valid"

**Gejala:** setiap permintaan setelah masuk dijawab `Not authenticated`; atau pengguna melihat `Session is no longer valid`; atau semua orang keluar sekaligus.
**Penyebab:** cookie bersifat `Secure` tetapi situs dibuka melalui http (`RS_PUBLIC_URL` adalah https, atau `RS_COOKIE_SECURE=true`); atau sesi pengguna telah diakhiri (keluar di tempat lain, penggantian kata sandi, perubahan peran atau organisasi, dinonaktifkan lalu diaktifkan kembali); atau `RS_SECRET_KEY` berubah; atau sesi telah mencapai `RS_SESSION_TTL_MINUTES`.
**Solusi:** buka RiftScope hanya melalui `RS_PUBLIC_URL` dengan https (§5.3); di luar kasus itu, masuk kembali. Setelah perubahan kunci, hal ini memang terjadi (§9.7).
**Sumber:** `api/app/deps.py` (`get_current_user`), `api/app/sessions.py`, `api/app/config.py`

#### TS-20 Permintaan API dari skrip ditolak

**Gejala:** permintaan dijawab dengan salah satu dari `Missing CSRF header` (403), `Not authenticated` (401), `Invalid, expired or revoked API token` (401), `This API token is read-only: it can only make GET requests` (403), `This action needs a signed-in person: API tokens cannot approve or grant` (403), atau `Missing permission: <permission>` (403).
**Penyebab:** sesuai urutan yang sama: permintaan dengan cookie sesi tetapi tanpa header CSRF; tidak ada sesi atau token yang valid (misalnya autentikasi HTTP Basic dengan `curl -u`, yang tidak diterima API: OI-05); token yang dicabut, kedaluwarsa atau tidak dikenal (menonaktifkan pemiliknya mencabut token tersebut, dan mengaktifkan kembali pemiliknya tidak menghidupkannya lagi); token hanya-baca pada permintaan yang mengubah sesuatu; persetujuan atau pemberian izin, yang memerlukan orang yang masuk secara langsung (§6.4); pemilik yang perannya tidak memiliki izin tersebut (§6.1).
**Solusi:** kirim `X-RiftScope-CSRF: 1` pada permintaan dengan cookie; masuk untuk mendapatkan cookie atau kirim `Authorization: Bearer <token>`; buat token baru (P-USR-07), tanpa **Read-only** jika skrip harus mengubah sesuatu; lakukan persetujuan di aplikasi web; gunakan akun yang perannya memiliki izin tersebut.
**Sumber:** `api/app/main.py` (`csrf_and_headers`), `api/app/api_tokens.py` (`authenticate`, `revoke_all`), `api/app/deps.py`

#### TS-21 Perubahan pada pengguna atau organisasi ditolak

**Gejala:** perubahan di **Govern → Users** atau **Govern → Organizations** ditolak dengan salah satu dari `Cannot remove the last active admin`; `You cannot demote or disable yourself`; `You cannot delete yourself`; `This account is recorded on work in RiftScope (projects, targets, scans, findings, reports or settings), so it cannot be deleted. Disable it instead.`; `A user with that email exists`; `An organization with that name exists`; `Choose the organization this client viewer belongs to`; `Only a client viewer is assigned to an organization`; `This install's <edition> edition allows <n> tester seats, and <m> are in use` (atau `organizations`); `Client viewer accounts needs the Professional edition or above; this install runs <edition>`; `API tokens needs the Standard edition or above; this install runs <edition>`.
**Penyebab:** aturan dalam §6.2 atau §6.3, batas lisensi, atau fitur yang tidak termasuk dalam edisi (§7.1).
**Solusi:** minta bantuan Admin lain, atau tambahkan Admin terlebih dahulu; nonaktifkan akun alih-alih menghapusnya (P-USR-03); pilih email atau nama lain; berikan organisasi hanya kepada client viewer, dan selalu kepada mereka; bebaskan seat (nonaktifkan pengguna yang memakai seat, atau ubah perannya menjadi Developer) atau tambah lisensi seat atau organisasi; dapatkan edisi yang mencakup fitur tersebut.
**Sumber:** `api/app/routers/users.py`, `api/app/routers/organizations.py`, `api/app/entitlements.py` (`assert_limit`, `_feature_message`)

### 11.3 Lisensi

#### TS-22 Lisensi ditolak saat dipasang

**Gejala:** **Install license** menampilkan "Rejected" dengan salah satu pesan di bawah.
**Penyebab:** kondisi di kolom **Penyebab**.
**Solusi:** seperti di kolom **Solusi**.

| Pesan | Penyebab | Solusi |
|---|---|---|
| `License signature does not verify against the trusted vendor key` | Ditandatangani dengan kunci yang tidak dipercaya instalasi ini (`RS_VENDOR_PUBLIC_KEY` yang salah, atau lisensi pengembangan pada instalasi produksi) | Bandingkan **Vendor signing key** dengan ID kunci vendor Anda; percayai kunci yang benar (P-KEY-04) |
| `This installation trusts no vendor key, so nothing can be verified: it runs as Community. A release build has the vendor's key built in; a build from source takes it from RS_VENDOR_PUBLIC_KEY` | Sama sekali tidak ada kunci tepercaya | Konfigurasikan kuncinya (§5.2.6) |
| `License file is malformed`, `License payload is invalid`, `License file is too large`, `License file exceeds 64 KB` | File rusak atau bukan lisensi | Minta file tersebut lagi kepada vendor |
| `This license is bound to installation <rsi_…>; this installation is <rsi_…>` | Diterbitkan untuk ID instalasi lain, misalnya sebelum basis data baru dibuat | Kirim ID instalasi ini kepada vendor, atau kirim permintaan aktivasi (P-LIC-02) |
| `This license expired on <date>; install a current license` | Lisensi telah melewati tanggal kedaluwarsanya | Minta lisensi yang masih berlaku kepada vendor |
| `This license was issued on <date>, before the installed one (<date>); an older license cannot replace a newer one` | Dokumen yang lebih lama daripada yang terpasang | Pasang lisensi yang lebih baru |
| `Send the license as a file or as a key` | Keduanya dikirim, atau tidak satu pun | Kirim tepat salah satunya |

**Sumber:** `api/app/offline/license.py` (`verify`), `api/app/offline/service.py` (`install_license`, `NO_TRUSTED_KEY`), `api/app/routers/offline.py` (`install_license`)

#### TS-23 Kunci lisensi atau kunci aktivasi ditolak

**Gejala:** salah satu dari `This is not a license key: it should start with RSK1-`, `This is not a license key: it is too short`, `The license key is incomplete or mistyped; paste the whole of it`, `‘<c>’ is not a character a key can contain`, `The key is damaged: its contents do not unpack`, `This RSK1 key is of a newer kind; upgrade RiftScope first`.
**Penyebab:** kunci terpotong atau salah ketik (checksum mendeteksi hal ini sebelum tanda tangan diperiksa), atau kunci berasal dari format yang lebih baru.
**Solusi:** tempelkan seluruh kunci lagi; huruf besar-kecil, spasi, tanda hubung dan pemisah baris tidak berpengaruh. Untuk format yang lebih baru, mutakhirkan RiftScope.
**Sumber:** `api/app/offline/licensekey.py`

#### TS-24 Aktivasi daring gagal

**Gejala:** pesan galat muncul di bawah **Activate online**, berupa salah satu pesan di bawah.
**Penyebab:** kondisi di kolom **Penyebab**.
**Solusi:** seperti di kolom **Solusi**.

| Pesan | Penyebab | Solusi |
|---|---|---|
| `Online activation is not set up on this install. Use the activation request and key.` | Tidak ada `RS_UPDATE_SERVER_URL`, atau `RS_AIR_GAPPED=true` | Lihat TS-26, atau lakukan aktivasi luring (P-LIC-02) |
| `The vendor's server could not be reached (<error>). Check the address and the network, or work from files: the activation request and key, and bundles.` | Alamat salah, atau tidak ada rute HTTPS dari `api` ke Update Server | Perbaiki `RS_UPDATE_SERVER_URL`; izinkan HTTPS keluar dari `api` |
| `Every installation this license allows is in use. Ask your vendor to release one, or to raise the limit.` | Kuota instalasi lisensi sudah habis | Hubungi vendor |
| `This installation is already registered with the vendor, and its token is not held here any more. Ask your vendor to release it, then try again.` | Token instans yang tersimpan hilang (misalnya setelah `RS_SECRET_KEY` diubah), atau instalasi sebelumnya telah diaktifkan secara luring | Minta vendor melepaskan pendaftarannya, lalu coba lagi |
| `The vendor revoked this installation's registration.`, `The license is bound to another installation.`, `The vendor revoked this license.`, `The vendor's server did not issue this license.`, `The vendor's server does not accept this license.` | Catatan vendor menolak instalasi atau lisensi ini | Hubungi vendor |
| `Install the license first, then activate it` | Belum ada lisensi yang terpasang | Pasang lisensinya (P-LIC-01) |

**Sumber:** `api/app/offline/online.py` (`_refusal`, `unreachable`, `activate`), `api/app/routers/offline.py` (`activate_license_online`)

#### TS-25 Lisensi dinilai terhadap tanggal yang lebih akhir daripada hari ini

**Gejala:** pesan lisensi diakhiri dengan `(the system clock reads <date>, earlier than <date>, which this install has already seen; the later date is used)`, dan lisensi mungkin menampilkan **Grace period** atau **Expired** lebih awal.
**Penyebab:** jam host tertinggal, atau pernah diatur terlalu maju; RiftScope menyimpan tanggal terakhir yang pernah dilihatnya.
**Solusi:** perbaiki jam host (HC-21). Jika tanggal masa depan yang salah sudah tercatat, minta vendor lisensi yang mencakup tanggal tersebut; tanggal yang tercatat tidak bergerak mundur.
**Sumber:** `api/app/offline/service.py` (`observe_date`, `license_status`)

#### TS-26 Activate online dan Check for updates tidak ditawarkan

**Gejala:** panel **Activate** hanya menampilkan langkah luring, **Check for updates** tidak ada, mode otomatis ditolak dengan `This install is air-gapped (RS_AIR_GAPPED): it never contacts the vendor, so it cannot check for updates by itself. Definitions arrive as bundles.` atau `No Update Server is configured (RS_UPDATE_SERVER_URL), so there is nothing to check. Definitions arrive as bundles.`, atau pemeriksaan menjawab `Online updates are not set up on this install. Import a bundle instead.`
**Penyebab:** `RS_UPDATE_SERVER_URL` kosong atau tidak sampai ke kontainer, atau `RS_AIR_GAPPED` bernilai `true`: selalu demikian pada file air-gapped, dan diwarisi dari image pada Coolify (OI-03). Atau mode pembaruan adalah **Off**.
**Solusi:** atur `RS_UPDATE_SERVER_URL`; pada Coolify, tambahkan juga `RS_AIR_GAPPED: "false"` ke environment `api` di file compose (P-INS-02, langkah 3) lalu deploy ulang; pilih **Manual**.
**Sumber:** `api/app/offline/online.py` (`base_url`), `api/app/offline/agent.py` (`forced_off`, `configure`), `api/app/routers/offline.py`, `deploy/Dockerfile.api`, `deploy/docker-compose.coolify.yml`

### 11.4 Definisi

#### TS-27 Bundel ditolak: tanda tangan atau kepercayaan

**Gejala:** `Bundle signature does not verify against the trusted key`, `Package signature does not verify against the trusted key` (per paket, kode `signature`), atau pesan "trusts no vendor key" dari TS-22.
**Penyebab:** bundel ditandatangani dengan kunci yang tidak dipercaya instalasi ini, misalnya kunci konten tersendiri milik Update Server.
**Solusi:** percayai juga kunci konten vendor (P-KEY-04), lalu impor lagi.
**Sumber:** `api/app/offline/bundle.py` (`verify`), `api/app/offline/package.py`, `api/app/offline/service.py` (`_verify_bundle`), `api/vendor-keys/README.md`

#### TS-28 Bundel ditolak: hak penggunaan

**Gejala:** salah satu dari `Definition updates need a license (Standard edition or above); this install keeps using the definitions it has`, `Definition updates needs the Standard edition or above; this install runs Community` (tombol impor juga dinonaktifkan), `This bundle was made on <date>, after the license's update subscription ended (<date>); renew it to install newer definitions`, atau per paket `Released on <date>, after the license's update subscription ended (<date>); renew it to install newer definitions` (kode `entitlement`).
**Penyebab:** tidak ada lisensi dengan `content.updates`, atau langganan pembaruan telah berakhir: definisi beku (§8.1).
**Solusi:** pasang lisensi yang mencakup pembaruan definisi, atau perpanjang lisensi (P-LIC-04). Definisi yang terpasang tetap digunakan selama itu.
**Sumber:** `api/app/offline/service.py` (`assert_content_entitled`), `api/app/offline/packages.py` (`import_file`, `_install_one`), `api/app/entitlements.py`

#### TS-29 Bundel ditolak: downgrade

**Gejala:** `Bundle <version> is not newer than the installed <version>; refusing to downgrade` (v1), atau per paket `Release #<n> is older than #<m>, which was installed before` (kode `downgrade`). Paket yang ditampilkan sebagai **already installed** bukan galat.
**Penyebab:** bundel tidak lebih baru daripada yang terpasang. Downgrade selalu ditolak.
**Solusi:** tidak perlu tindakan jika Anda sudah memiliki rilis yang lebih baru. Untuk kembali dari rilis yang bermasalah, minta vendor menariknya (§8.4).
**Sumber:** `api/app/offline/bundle.py` (`DowngradeError`), `api/app/offline/packages.py` (`_standing`)

#### TS-30 Bundel atau paket ditolak karena alasan lain

**Gejala:** impor atau pemeriksaan menolak bundel, atau sebuah paket, dengan salah satu dari `This bundle was built for license <id>; this install's license is <id>. A package bundle installs only under the license it was built for`; `This RiftScope does not read the <name> package yet; what it covers is built in` (kode `unsupported`); `The vendor withdrew this release` (kode `revoked`); `Needs RiftScope <version> or later; this is 0.1.0. Upgrade RiftScope to receive newer definitions` atau `Made for RiftScope up to <version>; this is 0.1.0` (kode `engine`); `Written for definitions schema <schema>; upgrade RiftScope first` (kode `schema`); `Bundle schema <n> is newer than supported (<m>); upgrade RiftScope first`; `The package is not the release the bundle's index lists` (kode `hash`); `Content hash mismatch for <file>`; `Content size mismatch for <file>`; `Not a readable bundle archive: <error>`.
**Penyebab:** bundel yang dibuat untuk lisensi lain; paket yang tidak dibaca oleh build ini (wajar untuk `remediation-kb` dan `taxonomy`); rilis yang ditarik vendor (wajar, §8.4); definisi yang dibuat untuk versi RiftScope lain; file yang rusak atau diubah.
**Solusi:** minta vendor bundel yang dibuat untuk lisensi Anda; tidak perlu tindakan untuk `unsupported` dan `revoked`; untuk `engine` dan `schema`, mutakhirkan RiftScope (§9.6); transfer ulang file yang rusak dan bandingkan checksum-nya dengan checksum dari vendor.
**Sumber:** `api/app/offline/packages.py`, `api/app/offline/bundle.py`, `api/app/offline/package.py`

#### TS-31 Check for updates gagal

**Gejala:** **Check for updates** menampilkan galat, seperti `Checking for updates is switched off on this install. Switch it to manual or automatic under Definition packages, or import a bundle.`, `A check for updates is already running. Its result will be shown here when it ends.`, `The catalog's signature does not verify against a trusted vendor key; nothing was installed`, `The catalog expired on <date>; check this server's clock and try again`, `The catalog was made for another license or installation`, `The vendor's catalog is in a newer form than this RiftScope reads; upgrade RiftScope first`, `The vendor revoked this license: it receives no more definitions. What is installed stays in use.`, atau salah satu pesan server dalam TS-24.
**Penyebab:** sesuai yang dikatakan setiap pesan. Tidak ada yang sedang digunakan yang berubah ketika pemeriksaan gagal.
**Solusi:** pilih **Manual**; tunggu pemeriksaan yang sedang berjalan; perbaiki jam (HC-21); percayai kunci vendor (P-KEY-04); mutakhirkan; atau hubungi vendor.
**Sumber:** `api/app/routers/offline.py` (`check_for_updates`), `api/app/offline/updates.py`

#### TS-32 Pembaruan otomatis terlambat atau gagal

**Gejala:** **Definition packages** menyatakan `That check is overdue: no process has made it. The process that runs scans makes it (the worker, when there is one), so it must be running, with RS_UPDATE_SERVER_URL set and a way to the vendor’s server.`, atau "Update failed: <error>" dan "<n> automatic checks failed in a row, so the next one waits longer".
**Penyebab:** eksekutor pemindaian (`worker` pada file root) tidak berjalan, tidak memiliki `RS_UPDATE_SERVER_URL`, atau firewall memblokir jalurnya ke Update Server (HC-04); atau server menolak (TS-31).
**Solusi:** jalankan eksekutor; izinkan eksekutor menjangkau host Update Server melalui HTTPS, atau beralih ke **Manual**. Pemeriksaan yang gagal diundur mulai dari 5 menit hingga satu hari; **Check for updates** tidak ikut ditahan.
**Sumber:** `api/app/offline/agent.py` (`overdue`, `OVERDUE_SECONDS`, konstanta back-off), `web/src/features/system/OfflinePage.tsx` (`LastCheck`), `api/app/worker.py`

### 11.5 Operasional

#### TS-33 Pemindaian yang disetujui tetap dalam antrean: tidak ada worker yang melapor

**Gejala:** pemindaian tetap **Queued**; panel **Scans** menampilkan `No scan worker has reported`, atau peringatan `No scan worker is reporting: <n> approved scan(s) are waiting and will not start until one is running`; monitor pemindaian dalam mode strict menjawab `503`.
**Penyebab:** `RS_SCAN_WORKER=external` (file root) dan worker berhenti, terus-menerus keluar (TS-02 sampai TS-04, TS-09, TS-10), atau tidak dapat menjangkau basis data.
**Solusi:** `docker compose ps worker`, `docker compose logs worker`, lalu `docker compose up -d worker`. Pemindaian dalam antrean dimulai ketika ada worker yang melapor, kecuali pemindaian tersebut telah menunggu lebih lama dari `RS_SCAN_APPROVAL_MAX_AGE_HOURS` dan diblokir (rencanakan ulang).
**Sumber:** `api/app/scanning/monitor.py` (`snapshot`), `web/src/features/scans/ScanMonitorPanel.tsx`, `deploy/README.md` (*Running scans in a separate worker*)

#### TS-34 Pemindaian berakhir terinterupsi, atau eksekutor terlambat

**Gejala:** `Executor '<id>' stopped responding <time> ago; its <n> running scan(s) are being closed out as interrupted`, atau `Executor '<id>' last reported <time> ago`; pemindaian tampil sebagai gagal dan terinterupsi.
**Penyebab:** eksekutor dimatikan, host-nya hilang, eksekutor di-restart, atau eksekutor kehilangan basis data dan mengakhiri pemindaiannya setelah signal grace.
**Solusi:** pulihkan eksekutor dan koneksi basis data; rencanakan ulang pemindaian yang terinterupsi. Rencanakan restart ketika tidak ada pemindaian yang berjalan.
**Sumber:** `api/app/scanning/monitor.py`, `api/app/worker.py`, `api/app/config.py`

#### TS-35 MobSF tidak tersedia

**Gejala:** **Deep analysis** menampilkan **MobSF** **not reachable** dengan `MobSF could not be reached (<error>)`, `MobSF refused the API key (RS_MOBSF_API_KEY)`, `MobSF did not answer <path> in <n> s` atau `MobSF answered <status>`; atau **not set up** (`MobSF is not configured (RS_MOBSF_URL)`); atau `RS_MOBSF_URL must start with http:// or https://`; atau sebuah job gagal dengan `MobSF had not finished the scan when its time limit was reached`.
**Penyebab:** kontainer `mobsf` mati atau masih dalam proses start (start pertamanya lambat); kuncinya berbeda antara `api`, `worker` dan `mobsf`; eksekutor tidak berada di jaringan `mobsf`; URL-nya salah; aplikasi besar memerlukan waktu lebih lama.
**Solusi:** `docker compose ps mobsf` dan `docker compose logs mobsf`; terapkan `RS_MOBSF_API_KEY` yang sama ke ketiganya dengan `docker compose up -d`; perbaiki `RS_MOBSF_URL`; naikkan `RS_MOBSF_TIMEOUT_SECONDS`.
**Sumber:** `api/app/apk/mobsf.py`, `api/app/apk/pipeline.py` (`availability`), `web/src/features/apk/ApkEnginesPanel.tsx`, `compose.yaml`

#### TS-36 Nuclei, ZAP, jadx atau apktool tidak ada di image

**Gejala:** tahap **Decompile** menampilkan **not set up**, ZAP tidak ditawarkan dalam rencana pemindaian, atau Nuclei melaporkan `"binary": false`; build image mencetak `WARNING: Nuclei was not installed …`, `WARNING: jadx/apktool were not installed …` atau `WARNING: ZAP was not installed …`.
**Penyebab:** host build tidak dapat mengunduh alat tersebut, atau unduhannya tidak cocok dengan checksum yang dipublikasikan.
**Solusi:** bangun ulang dengan akses yang tercantum di §3.2 dan tanpa hasil cache: `docker compose build --no-cache api worker` (jalur air-gapped: `docker compose -f deploy/docker-compose.offline.yml build --no-cache api`, lalu ulangi P-INS-03).
**Sumber:** `api/Dockerfile`, `deploy/Dockerfile.api`

#### TS-37 Notifikasi email tidak terkirim

**Gejala:** log pengiriman menampilkan `SMTP is not configured (set RS_SMTP_HOST)`, `the channel has no recipients`, atau galat SMTP berbentuk `<ErrorName>: <message>`; kanal menampilkan **not configured**.
**Penyebab:** relay belum dikonfigurasi; port, mode TLS, sertifikat atau login yang salah; relay tidak dapat dijangkau dari `api`.
**Solusi:** periksa `RS_SMTP_*` (port `465` adalah TLS implisit; port lain memakai STARTTLS selama `RS_SMTP_STARTTLS=true`, dengan sertifikat relay diverifikasi) lalu terapkan; gunakan **Test** untuk mencoba lagi. Setiap pengiriman dicoba hingga 5 kali.
**Sumber:** `api/app/notify.py` (`send_email`, `_send_email`), `web/src/features/system/NotificationsPage.tsx`

#### TS-38 Pengiriman webhook diblokir atau ditolak

**Gejala:** log pengiriman menampilkan `blocked: the URL must start with https://`, `blocked: plain http is not allowed (set RS_NOTIFY_ALLOW_HTTP=true to permit)`, `blocked: <host> resolves to a <category> address (<ip>), which is refused (set RS_NOTIFY_ALLOW_PRIVATE=true to permit internal destinations)`, `blocked: the URL must not contain a username or password`, `HTTP <status>: redirects are not followed`, atau `the signing secret could not be decrypted`.
**Penyebab:** pengaman lalu lintas keluar menolak URL tersebut, penerima melakukan pengalihan (redirect), atau rahasia disimpan dengan `RS_SECRET_KEY` yang lain.
**Solusi:** gunakan URL `https://` publik tanpa kredensial; longgarkan pengaman hanya untuk penerima internal (§5.5); untuk rahasia, masukkan lagi (TS-39).
**Sumber:** `api/app/outbound.py` (`vet_url`), `api/app/notify.py` (`_send_webhook`, `channel_secret`)

#### TS-39 Rahasia yang tersimpan tidak dapat didekripsi

**Gejala:** pemeriksaan pada P-OPS-04 langkah 8 mencetak jumlah `do not` di atas nol; pengiriman webhook gagal dengan `the signing secret could not be decrypted`; sinkronisasi pelacak isu gagal dengan `the stored tracker token could not be decrypted; enter it again`; pemindaian terautentikasi atau **Test login** gagal karena tidak ada kredensial meskipun target menampilkannya sebagai sudah diatur; panggilan daring melaporkan bahwa instalasi sudah terdaftar.
**Penyebab:** `RS_SECRET_KEY` berbeda dari kunci yang dipakai saat rahasia disimpan: kunci telah dirotasi, file env yang salah dipulihkan, atau `api` dan `worker` berjalan dengan kunci yang berbeda.
**Solusi:** jika Anda memiliki kunci aslinya, kembalikan kunci itu pada kedua layanan lalu terapkan. Jika tidak, masukkan ulang rahasianya (P-KEY-01, langkah 6 dan 7).
**Sumber:** `api/app/crypto.py`, `api/app/target_auth.py` (`_stored_secret`), `api/app/notify.py`, `api/app/trackers/service.py`, `api/app/offline/online.py` (`_stored_token`)

#### TS-40 AI Console menampilkan AI sebagai salah konfigurasi

**Gejala:** AI Console menampilkan galat konfigurasi: `the hosted (anthropic) model requires outbound internet and is not allowed on an air-gapped deployment — use a self-hosted model or the built-in proposer`, `self-hosted AI requires RS_AI_BASE_URL to be set`, atau `unknown AI mode '<value>'`; atau label model diakhiri `a configured model needs the Professional edition`.
**Penyebab:** `RS_AI_MODE=anthropic` dengan `RS_AIR_GAPPED=true` (termasuk Coolify sebagaimana dikirimkan, OI-03); `self_hosted` tanpa URL dasar; mode yang salah eja; atau lisensi tanpa `ai.models`.
**Solusi:** perbaiki pengaturan AI pada `api` dan `worker` (P-CFG-07), atau gunakan proposer bawaan.
**Sumber:** `api/app/ai/providers/__init__.py` (`current_mode`, `_raw_mode`), `api/app/ai/service.py` (`status`)

#### TS-41 Permintaan dijawab "The server is busy"

**Gejala:** `503` dengan `The server is busy. Try again in a moment.`
**Penyebab:** permintaan yang melebihi `RS_MAX_CONCURRENT_REQUESTS` menunggu lebih lama daripada `RS_REQUEST_QUEUE_SECONDS`.
**Solusi:** lihat §9.8 dan P-CFG-09. Aplikasi web mencoba ulang sendiri satu kali untuk pembacaan data yang gagal.
**Sumber:** `api/app/admission.py` (`BUSY`)

#### TS-42 Unggahan gagal dengan 413 atau kehabisan waktu

**Gejala:** unggahan atau impor menjawab `413`, atau berhenti setelah beberapa menit.
**Penyebab:** batas ukuran body atau timeout di proxy luar Anda lebih kecil daripada milik RiftScope, atau file melebihi batas rutenya (§5.3), atau APK melebihi `RS_APK_MAX_MB`.
**Solusi:** beri proxy luar setidaknya 20 MB (512 MB untuk unggahan API satu file utuh) dan 300 detik; kirim bundel besar melalui aplikasi web, yang mengirimnya per bagian.
**Sumber:** `deploy/nginx.conf`, `api/app/body_limit.py`, `api/app/staging.py`, `api/app/uploads.py`

#### TS-43 Rantai audit rusak

**Gejala:** **Govern → Audit log** menampilkan **Broken at #<id>**; `/api/audit/verify` menjawab `"ok": false` dengan `first_bad_id`.
**Penyebab:** sebuah entri diubah atau dihapus di luar RiftScope (trigger basis data dilewati dengan hak superuser), atau basis data tersebut bukan basis data yang dicadangkan.
**Solusi:** perlakukan sebagai insiden keamanan. Jangan mengubah basis data; buat cadangan dari keadaannya saat ini (P-OPS-03) dan simpan log-nya; bandingkan dengan salinan arsip Anda (P-OPS-02); libatkan dukungan vendor. RiftScope tidak memperbaiki rantai tersebut.
**Sumber:** `api/app/audit.py` (`verify_chain`), `api/alembic/versions/0002_phase1_engagement_authorization_core.py`, `web/src/features/audit/AuditPage.tsx`

## Lampiran A. Pemeriksaan cakupan konfigurasi

### A.1 Metode

Pemeriksaan ini membuktikan bahwa §5.2 mendokumentasikan setiap pengaturan dan tidak ada yang lain. Pemeriksaan mengurai `api/app/config.py` dengan modul `ast` Python (tidak mengimpor aplikasi, sehingga tidak memerlukan dependensi), mengambil setiap field beranotasi dari kelas `Settings` kecuali `model_config`, dan membentuk nama variabel sebagai `RS_` ditambah nama field dalam huruf kapital. Kelas `Settings` menetapkan `env_prefix="RS_"` dan tidak mendefinisikan alias. Kemudian pemeriksaan membaca setiap baris tabel dalam panduan ini (versi bahasa Inggris, yang dibaca skrip) yang header-nya diawali `| Variable | Default | Type / allowed values |` (§5.2.1 sampai §5.2.13) dan membandingkan kedua himpunan tersebut. Tabel khusus compose (§5.2.14) memiliki header yang berbeda dan tidak dihitung.

### A.2 Skrip

Jalankan dari root checkout RiftScope:

```bash
python3 - <<'EOF'
import ast, re, sys

src = ast.parse(open("api/app/config.py").read())
cls = next(n for n in src.body if isinstance(n, ast.ClassDef) and n.name == "Settings")
code = {f"RS_{s.target.id.upper()}" for s in cls.body
        if isinstance(s, ast.AnnAssign) and s.target.id != "model_config"}

doc, rows, in_table = open("docs/admin-manual/ADMIN-MANUAL.en.md").read().splitlines(), [], False
for line in doc:
    if line.startswith("| Variable | Default | Type / allowed values |"):
        in_table = True
    elif in_table and line.startswith("| `RS_"):
        rows.append(re.match(r"\| `(RS_[A-Z0-9_]+)`", line).group(1))
    elif not line.startswith("|"):
        in_table = False

documented = set(rows)
print(f"settings in config.py: {len(code)}")
print(f"rows in the reference tables: {len(rows)} ({len(documented)} distinct)")
print("missing from the manual:", sorted(code - documented) or "none")
print("in the manual but not in config.py:", sorted(documented - code) or "none")
print("documented more than once:", sorted({r for r in rows if rows.count(r) > 1}) or "none")
sys.exit(0 if code == documented and len(rows) == len(documented) else 1)
EOF
```

### A.3 Hasil

Dijalankan pada 2026-11-15 terhadap commit `814d332` dan versi panduan ini; status keluar `0`:

```text
settings in config.py: 77
rows in the reference tables: 77 (77 distinct)
missing from the manual: none
in the manual but not in config.py: none
documented more than once: none
```

Variabel yang bukan pengaturan (khusus compose, khusus image, dan argumen build) dicantumkan terpisah di §5.2.14.

**Sumber:** `api/app/config.py` (`Settings`, `model_config`)

## Lampiran B. Referensi perintah

Perintah berlaku untuk `compose.yaml` di root dan dijalankan dari root checkout. Pada jalur air-gapped, letakkan `--env-file deploy/offline.env -f deploy/docker-compose.offline.yml` setelah `docker compose` (tidak ada layanan `worker` atau `mobsf`).

| Tujuan | Perintah | Catatan |
|---|---|---|
| Memvalidasi konfigurasi compose | `docker compose config --quiet` | Tidak mencetak apa pun jika valid |
| Membangun image | `docker compose build` | Host build air-gapped: `docker compose -f deploy/docker-compose.offline.yml build` |
| Membangun ulang tanpa cache | `docker compose build --no-cache api worker` | Mengulang unduhan alat (TS-36) |
| Menjalankan atau menerapkan perubahan | `docker compose up -d` | Instalasi pertama: `docker compose up -d --build` |
| Menjalankan basis data saja | `docker compose up -d db` | Pemulihan (P-OPS-04) |
| Menghentikan layanan | `docker compose stop worker api web` | Pemindaian yang sedang berjalan berakhir sebagai terinterupsi |
| Menghapus kontainer, mempertahankan data | `docker compose down` | |
| Menghapus kontainer dan semua data | `docker compose down -v` | Menghapus setiap catatan dan seluruh konten |
| Status | `docker compose ps` | |
| Log | `docker compose logs -f --since 1h api` | Layanan: `api`, `worker`, `web`, `db`, `mobsf` |
| Menampilkan pengaturan di dalam kontainer | `docker compose exec api printenv <VARIABLE>` | |
| Kesehatan | `curl -fsS <base-url>/api/health` | `{"status":"ok"}` |
| Revisi skema | `docker compose exec api alembic current` | `0040 (head)` pada build yang didokumentasikan |
| Menerapkan migrasi secara manual | `docker compose exec api alembic upgrade head` | Biasanya otomatis pada setiap start `api` |
| Membuat administrator pertama (seed) | `docker compose exec api python -m app.seed` | Membuat Admin dari `RS_ADMIN_*` hanya jika belum ada; jika sudah ada, mencatat `Admin already present; nothing to seed`. Biasanya otomatis pada setiap start `api` |
| Proses worker pemindaian | `python -m app.worker` | Perintah layanan `worker`; jalankan hanya sebagai layanan |
| Proses server API | `uvicorn app.main:app --host 0.0.0.0 --port 8000` | Bagian dari perintah start image, setelah migrasi dan seed |
| Shell basis data | `docker compose exec db psql -U riftscope -d riftscope` | File root dan air-gapped; Coolify memakai pengguna yang dihasilkannya |
| Dump basis data | `docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > riftscope-db-<date>.dump` | P-OPS-03 |
| Pemulihan basis data | `docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --exit-on-error' < riftscope-db-<date>.dump` | Ke basis data yang kosong (P-OPS-04) |
| Arsip konten | `docker compose run --rm --no-deps -T api tar -C /data/offline -czf - . > riftscope-content-<date>.tgz` | P-OPS-03 |
| Menyimpan dan memuat image | `docker save riftscope/api:offline riftscope/web:offline postgres:16 \| gzip > riftscope-images.tar.gz`; `docker load < riftscope-images.tar.gz` | Transfer air-gapped |
| Membuat rahasia | `openssl rand -hex 32` (kunci); `openssl rand -hex 24` (kata sandi basis data) | |
| Masuk untuk panggilan API | `curl -fsS -c rs-cookies -H 'X-RiftScope-CSRF: 1' -H 'Content-Type: application/json' -d '{"email":"<admin-email>","password":"<admin-password>"}' <base-url>/api/auth/login` | Lalu `-b rs-cookies -H 'X-RiftScope-CSRF: 1'` pada setiap panggilan; hapus `rs-cookies` sesudahnya |
| Memanggil API dengan token | `curl -fsS -H "Authorization: Bearer <token>" <base-url>/api/auth/me` | Tidak perlu header CSRF |
| Memverifikasi file lisensi secara luring (alat vendor di dalam image) | `docker compose cp <license>.riftlicense api:/tmp/license.riftlicense`, `docker compose cp <vendor-public-key>.pem api:/tmp/vendor.pem`, lalu `docker compose exec --user root api python tools/riftlicense.py verify --pub /tmp/vendor.pem /tmp/license.riftlicense` | Pemeriksaan awal opsional. Mencetak `state=<state>` dan pesan lisensi; perintah ini memeriksa tanda tangan dan tanggal, bukan pengikatan ke instalasi ini. Subperintah lain dari `tools/riftlicense.py` (menerbitkan, mengonversi menjadi kunci, mengikat) dan `tools/riftbundle.py` (membuat kunci, mengemas dan memverifikasi bundel v1) hanya untuk pengembangan di sisi vendor |

**Sumber:** `compose.yaml`, `deploy/docker-compose.offline.yml`, `api/Dockerfile`, `deploy/Dockerfile.api`, `api/app/seed.py`, `api/app/worker.py`, `api/alembic.ini`, `api/tools/riftlicense.py`, `api/tools/riftbundle.py`, `deploy/README.md` (§7), `.github/workflows/ci.yml`

## Lampiran C. Glosarium

| Istilah | Arti |
|---|---|
| Aktivasi (activation) | Mengikat lisensi ke satu instalasi (`instance`), dengan kunci aktivasi (luring) atau **Activate online** |
| Permintaan aktivasi (activation request) | Teks `RSR1-…` yang ditampilkan RiftScope untuk aktivasi luring; tidak rahasia |
| Batas admisi (admission limit) | Jumlah permintaan yang dilayani satu proses API sekaligus (`RS_MAX_CONCURRENT_REQUESTS`) |
| Air-gapped (terisolasi penuh dari jaringan) | Instalasi dengan `RS_AIR_GAPPED=true`; instalasi ini tidak pernah menghubungi Update Server |
| Token API (API token) | Token bearer pribadi `rs_…` yang bertindak sebagai pemiliknya; tidak pernah dapat dipakai untuk persetujuan atau pemberian izin |
| Rantai audit (audit chain) | Rantai hash atas entri audit; **Chain intact** jika setiap hash cocok |
| Bundel (bundle) | Arsip definisi bertanda tangan: bundel paket (v2, dibuat untuk satu lisensi) atau bundel v1 (satu versi) |
| Client viewer | Peran hanya-baca (`ClientViewer`) yang dipatok ke satu organisasi |
| Community | Edisi gratis yang berlaku setiap kali tidak ada lisensi yang valid |
| Volume konten (content volume) | Volume Docker di `/data/offline` (`RS_OFFLINE_DATA_DIR`) yang menyimpan definisi yang diimpor, template yang diunggah, dan APK yang menunggu analisis |
| Paket definisi (definition package) | Satu kumpulan konten vendor (`cve-db`, `nuclei-templates`, `web-rules`, `probe-lists`, `apk-rules`) dengan versi dan tanda tangannya sendiri |
| Edisi (edition) | Community, Standard, Professional atau Enterprise; menentukan fitur dan batas bawaan |
| Eksekutor embedded atau eksternal | Pemindaian dieksekusi oleh proses API (`RS_SCAN_WORKER=embedded`) atau oleh proses worker (`external`) |
| Hak penggunaan (entitlement) | Apa yang diizinkan oleh lisensi yang berlaku; penolakan membawa kode `feature`, `limit` atau `entitlement` |
| Definisi beku (frozen definitions) | Keadaan setelah langganan pembaruan berakhir: definisi yang terpasang tetap digunakan, definisi yang lebih baru ditolak |
| Masa tenggang (grace period) | Hari-hari setelah tanggal kedaluwarsa lisensi (14 hari kecuali lisensi menentukan lain) ketika lisensi masih berlaku |
| ID instalasi (installation ID) | `rsi_` diikuti 32 digit heksadesimal, dibuat sekali dan disimpan di basis data; lisensi dapat diikat kepadanya |
| Kill switch (penghenti darurat) | Kontrol yang menghentikan semua pemindaian sekaligus; melanjutkannya memerlukan orang yang masuk secara langsung |
| Kunci lisensi (license key) | Lisensi dalam bentuk teks (`RSK1-…`), dokumen bertanda tangan yang sama dengan file `.riftlicense` |
| Khusus orang (person only) | Rute yang menolak permintaan yang dibuat dengan token API |
| Rules of Engagement (RoE), aturan pelaksanaan pengujian | Dokumen bertanda tangan yang mengotorisasi pengujian terhadap target suatu proyek |
| Eksekutor pemindaian (scan executor) | Proses yang menjalankan pemindaian yang disetujui: `worker`, atau `api` dalam mode embedded |
| Proxy ruang lingkup (scope proxy) | Proxy keluar (egress proxy) per pemindaian yang hanya membiarkan lalu lintas pemindaian mencapai target yang telah diotorisasi |
| Seat (kuota pengguna; seat penguji) | Dipakai oleh setiap Admin, Lead atau Tester yang aktif; lisensi membatasi jumlahnya |
| Versi sesi (session version) | Penghitung per pengguna yang dibawa dalam setiap token sesi; menaikkannya mengakhiri semua sesi yang lebih lama |
| Update Server (server pembaruan) | Server milik vendor yang menerbitkan lisensi dan mendistribusikan definisi |
| Kunci publik vendor (vendor public key) | Kunci Ed25519 yang harus memverifikasi lisensi dan bundel |
| Rilis yang ditarik (withdrawn release) | Rilis definisi yang dicabut vendor; rilis ini digantikan dan tidak pernah dapat dipasang lagi |

## Lampiran D. Butir terbuka

| ID | Jenis | Deskripsi | Sumber | Tindakan yang disarankan |
|---|---|---|---|---|
| OI-01 | Ketidaksesuaian | `compose.yaml` meneruskan `RS_ENV: ${RS_ENV:-development}` dan `.env.example` menetapkan `RS_ENV=development`, sehingga instalasi yang mengikuti bagian *Quick start* di README berjalan tanpa pengaman produksi (kunci lemah dan kunci vendor pengembangan diterima). | `compose.yaml`, `.env.example`, `README.md`, `api/app/config.py` | Jadikan `production` sebagai nilai bawaan di file compose, atau minta pembaca mengaturnya |
| OI-02 | Ketidaksesuaian | `deploy/README.md` (§3, §4) menyuruh mengisi `deploy/offline.env` lalu menjalankan `docker compose -f deploy/docker-compose.offline.yml up -d`. `POSTGRES_PASSWORD`, `RS_PUBLIC_URL`, `RS_COOKIE_SECURE` dan `RS_HTTP_PORT` dibaca melalui interpolasi, dan entri `environment:` dalam file tersebut menimpa `env_file:`-nya, sehingga tanpa `--env-file deploy/offline.env` basis data mendapat kata sandi `riftscope` dan URL publik tetap `http://localhost:8080`. Panduan ini selalu menyertakan `--env-file`; hal ini belum diverifikasi pada sistem yang berjalan. | `deploy/README.md`, `deploy/docker-compose.offline.yml`, `deploy/offline.env.example` | Konfirmasi dalam AC-AM-05; tambahkan `--env-file` ke README, atau baca nilai-nilai ini dari `env_file` |
| OI-03 | Ketidaksesuaian | `deploy/Dockerfile.api` menetapkan `RS_AIR_GAPPED=true` dan `deploy/docker-compose.coolify.yml` tidak menimpanya. Karena itu pada Coolify, **Activate online**, **Check for updates**, pembaruan otomatis dan `RS_AI_MODE=anthropic` tidak tersedia, meskipun bagian Coolify di README dan komentar di file compose menawarkannya. | `deploy/Dockerfile.api`, `deploy/docker-compose.coolify.yml`, `deploy/README.md`, `api/app/offline/online.py`, `api/app/ai/providers/__init__.py` | Atur `RS_AIR_GAPPED: "false"` di file Coolify, atau dokumentasikan batasan ini |
| OI-04 | Kesenjangan | File Coolify meneruskan 17 variabel `RS_`: tidak ada untuk OIDC atau SMTP, dan tidak ada `RS_AI_BASE_URL`, `RS_AI_API_KEY`, `RS_AI_MODEL` maupun `RS_AI_MINUTES_SAVED`, yang disebut dalam bagian Coolify di README. Belum diverifikasi: apakah Coolify menyuntikkan variabel lain yang didefinisikan di UI-nya ke dalam kontainer. | `deploy/docker-compose.coolify.yml`, `deploy/README.md` | Tambahkan variabel-variabel tersebut ke file Coolify; konfirmasi perilaku Coolify |
| OI-05 | Ketidaksesuaian | `deploy/README.md` (§5, §6) menampilkan `curl -u "$ADMIN" …`. API tidak menerima autentikasi HTTP Basic: hanya cookie sesi (dengan header CSRF) atau token API Bearer. | `deploy/README.md`, `api/app/deps.py`, `api/app/main.py` | Perbaiki contoh di README |
| OI-06 | Ketidaksesuaian | `.env.example` mencantumkan `RS_APK_ANALYSIS_SECONDS` dan `RS_APK_DECOMPILE_DISK_MB` yang dikomentari, tetapi `compose.yaml` tidak meneruskan keduanya ke `api` maupun `worker`; mengaturnya di `.env` tidak berpengaruh. | `.env.example`, `compose.yaml` | Teruskan keduanya di `compose.yaml`, atau hapus dari `.env.example` |
| OI-07 | Kesenjangan | Di `compose.yaml`, `db`, `api` dan `web` tidak memiliki kebijakan restart (hanya `worker` dan `mobsf` yang memilikinya), sehingga ketiganya tidak kembali berjalan setelah Docker atau host di-restart. | `compose.yaml` | Tambahkan `restart: unless-stopped`; sementara itu gunakan P-CFG-02 |
| OI-08 | Kesenjangan | Tidak ada reset kata sandi administrator dan tidak ada pembukaan kunci akun secara manual, baik di UI, API, maupun perintah. Pengguna yang lupa kata sandi dan tidak memiliki SSO tidak dapat dibantu melalui produk; penguncian akun hanya berakhir setelah `RS_LOCKOUT_MINUTES`; kata sandi admin pertama yang hilang tidak memiliki jalur pemulihan. | `api/app/routers/users.py`, `api/app/schemas.py` (`UserUpdateIn`), `api/app/routers/auth.py`, `api/app/seed.py` | Keputusan pemilik produk; tetapkan prosedur pemulihan yang didukung |
| OI-09 | Kesenjangan | nginx bawaan menimpa `X-Real-IP` dengan alamat peer-nya. Di belakang proxy TLS luar, termasuk milik Coolify, log audit mencatat alamat proxy, bukan alamat pengguna. | `deploy/nginx.conf`, `web/nginx.conf`, `api/app/deps.py` (`client_ip`) | Dukung proxy luar yang tepercaya (nginx `real_ip`) |
| OI-10 | Kesenjangan | Merotasi `RS_SECRET_KEY` membuat rahasia yang tersimpan tidak dapat dibaca: tidak ada dukungan enkripsi ulang atau kunci ganda, dan token instans Update Server hilang. | `api/app/crypto.py`, `api/app/offline/online.py` | Tambahkan rotasi kunci dengan enkripsi ulang |
| OI-11 | Ketidaksesuaian | `deploy/README.md` menyebut nilai bawaan `RS_SCAN_WORKER_ID` sebagai `worker`; nilai bawaan di kode kosong (worker kemudian memakai `worker`; API embedded selalu memakai `api` dan mengabaikan pengaturan ini). | `deploy/README.md`, `api/app/config.py`, `api/app/scanning/dispatch.py` (`owner_id`) | Perbaiki tabel di README |
| OI-12 | Kesenjangan | Penentuan ukuran (sizing) bertumpu pada satu uji beban terhadap commit `1dfa8b2`, yang dijalankan secara native tanpa Docker. Sumber tidak memberikan angka untuk ukuran image, disk untuk image, pertumbuhan volume konten atau basis data, maupun MobSF, dan hanya menjelaskan unduhan alat `linux_amd64`. | `docs/load-test-2026-11-13.md`, `api/Dockerfile`, `deploy/Dockerfile.api` | Ukur pada build yang didokumentasikan selama AC-AM-04 |
| OI-13 | Kesenjangan | `deploy/docker-compose.offline.yml` tidak memiliki layanan MobSF maupun worker. `deploy/README.md` menyuruh memuat image MobSF untuk penggunaan air-gapped tetapi tidak memberikan definisi layanannya. | `deploy/docker-compose.offline.yml`, `deploy/README.md`, `deploy/offline.env.example` | Sertakan blok layanan opsional |
| OI-14 | Kesenjangan | README menyarankan beberapa proses API, semuanya kecuali satu dengan `RS_BACKGROUND_JOBS=false`; file compose yang dikirimkan hanya mendefinisikan satu layanan `api`, dan nginx hanya meneruskan ke `api:8000`. | `deploy/README.md` (*Capacity of the API process*), `compose.yaml`, `deploy/nginx.conf` | Sediakan tata letak multiproses yang telah diuji |
| OI-15 | Kesenjangan | Aplikasi web tidak menampilkan keadaan "frozen" untuk definisi; administrator menyimpulkannya dari **Updates until** dan dari pesan penolakan. | `web/src/features/system/OfflinePage.tsx`, `api/app/offline/service.py` | Pertimbangkan keadaan yang terlihat di UI |
| OI-16 | Pertanyaan | Setiap file compose menghubungkan aplikasi sebagai superuser PostgreSQL (`POSTGRES_USER`), sehingga siapa pun yang memegang kredensial tersebut dapat menghapus trigger log audit, dan rantai hash tidak memiliki kunci rahasia. Tinjauan 2026-11-12 mencantumkan hal ini sebagai masih terbuka. | `docs/review-2026-11-12.md`, `api/app/audit.py`, `compose.yaml` | Gunakan peran aplikasi yang bukan superuser; pertimbangkan rantai berkunci |
| OI-17 | Belum diverifikasi | Apakah `SERVICE_PASSWORD_ADMIN` yang dihasilkan Coolify memiliki setidaknya 12 karakter. Jika tidak, seed mengabaikannya dan mencetak kata sandi yang dihasilkan sebagai gantinya. | `deploy/docker-compose.coolify.yml`, `api/app/seed.py` | Periksa pada deployment Coolify |
| OI-18 | Ketidaksesuaian | `deploy/README.md` §2 menyimpan `postgres:16` tanpa menariknya terlebih dahulu (build tidak menariknya), dan header `deploy/docker-compose.offline.yml` menyarankan `up -d --build`, yang tidak mungkin berhasil pada host air-gapped. | `deploy/README.md`, `deploy/docker-compose.offline.yml` | Tambahkan `docker pull postgres:16`; hapus `--build` dari header |
| OI-19 | Ketidaksesuaian | `.env.example` menyatakan bahwa `RS_TRUST_DEV_VENDOR_KEY` ditolak di luar `RS_ENV=development`; kode memperlakukan `development`, `dev`, `local`, `test`, `testing` dan `ci` sebagai mode pengembangan. | `.env.example`, `api/app/config.py` (`_DEVELOPMENT_ENVS`) | Selaraskan komentarnya |
| OI-20 | Kesenjangan | `RS_OIDC_DEFAULT_ROLE` tidak divalidasi saat start; nilai yang tidak valid membuat proses masuk SSO pertama yang di-auto-provision gagal dengan galat server. | `api/app/config.py`, `api/app/routers/oidc.py` | Validasi nilainya di `Settings` |
| OI-21 | Pertanyaan | `compose.yaml` memakai image tanpa pin `opensecurity/mobile-security-framework-mobsf:latest`, sehingga instalasi berbeda-beda tergantung hari image itu ditarik. | `compose.yaml`, `deploy/docker-compose.coolify.yml` | Pin versi atau digest |
| OI-22 | Kesenjangan | **Govern → Organizations** hanya dapat menambahkan organisasi; mengganti nama memerlukan API (`PATCH /api/organizations/{org_id}`), dan organisasi tidak dapat dihapus. | `web/src/features/organizations/OrganizationsPage.tsx`, `api/app/routers/organizations.py` | Keputusan pemilik produk |
| OI-23 | Belum diverifikasi | Prosedur bergantung pada perilaku standar Docker Compose yang tidak dapat diuji oleh tinjauan dokumen ini (Docker tidak dijalankan): `COMPOSE_FILE` dibaca dari `.env` (P-CFG-02), interpolasi dari `--env-file` dengan `environment:` yang menimpa `env_file:` (P-INS-04), `docker compose run --no-deps` untuk volume konten (P-OPS-03, P-OPS-04) dan `down --rmi` (P-OPS-08). | `compose.yaml`, `deploy/docker-compose.offline.yml` | Konfirmasi selama AC-AM-04 sampai AC-AM-06 |
| OI-24 | Kesenjangan | `deploy/Dockerfile.api` dibangun dari root repositori dengan `COPY api/ ./`, dan tidak ada `.dockerignore` yang berlaku untuk build tersebut: tidak ada di root dan tidak ada `deploy/Dockerfile.api.dockerignore`, sedangkan `api/.dockerignore` hanya melayani build `compose.yaml` di root. `api/.env`, `api/.venv` atau `api/tests` di checkout build ikut tersalin ke image air-gapped dan Coolify, dan `Settings` membaca `/app/.env` (`env_file=".env"`), sehingga `api/.env` milik developer akan mengonfigurasi kontainer produksi untuk setiap nilai yang tidak diatur oleh environment. | `deploy/Dockerfile.api`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `api/.dockerignore`, `api/app/config.py` (`model_config`) | Tambahkan `deploy/Dockerfile.api.dockerignore` atau `.dockerignore` di root yang mengecualikan `.env`, `.venv` dan `tests`; sementara itu HC-20 |
| OI-25 | Belum diverifikasi | Bagaimana penyedia identitas yang tidak dapat dijangkau `api` tampil. `oidc_callback` hanya mengubah `OAuthError` milik Authlib menjadi `?error=sso_failed`; galat jaringan saat `/api/auth/oidc/login` atau `/api/auth/oidc/callback` menghubungi penyedia tidak ditangkap di sana dan kemungkinan besar berakhir dengan Internal Server Error. Tidak diuji: tidak ada penyedia identitas yang tersedia untuk tinjauan ini. | `api/app/routers/oidc.py` (`oidc_login`, `oidc_callback`) | Konfirmasi dengan issuer yang tidak dapat dijangkau; tambahkan entri pemecahan masalah, atau petakan galat jaringan ke `sso_failed` |
| OI-26 | Kesenjangan | `.env.example` mengisi `RS_MOBSF_API_KEY` dengan placeholder yang dipublikasikan, `change-me-openssl-rand-hex-32`. `compose.yaml` hanya mewajibkan variabel itu tidak kosong (`:?`), dan tidak ada yang menolak placeholder yang dipublikasikan tersebut, tidak seperti `RS_SECRET_KEY` (TS-02), sehingga instalasi yang mempertahankannya menjalankan MobSF dengan kunci yang diketahui publik. | `.env.example`, `compose.yaml`, `api/app/config.py` (`secret_key_problem`), `api/app/apk/mobsf.py` | Kosongkan nilai contoh agar Compose berhenti karenanya, atau tolak nilai `change-me` saat start; sementara itu HC-07 |
| OI-27 | Ketidaksesuaian | `deploy/README.md` (*Network posture*, *Running scans in a separate worker*) menyatakan bahwa mesin pemindaian adalah satu-satunya lalu lintas keluar yang dimulai RiftScope dan bahwa, dengan worker, aturan egress berlaku untuk kontainer worker. Dalam kode, proses `api` sendiri yang mengirim uji ulang suatu temuan (dijalankan di thread milik `api`), **Test login**, serta pencarian DNS TXT dan permintaan `/.well-known/riftscope-challenge.txt` untuk verifikasi kepemilikan, dalam setiap tata letak. HC-04 hanya memeriksa `worker`. | `deploy/README.md`, `api/app/routers/findings.py`, `api/app/scanning/retest.py`, `api/app/routers/targets.py`, `api/app/verification.py` | Perbaiki README; perluas HC-04 ke kontainer `api` (§2.3 dan §3.2 kini mencantumkan alur ini) |
| OI-28 | Belum diverifikasi | P-INS-03 langkah 3, seperti `deploy/README.md` §2, membangun dengan `-f deploy/docker-compose.offline.yml` sebelum `deploy/offline.env` ada, padahal layanan `api` dalam berkas itu menyebut `env_file: offline.env`. Apakah `docker compose build` menolak berjalan selama berkas itu belum ada bergantung pada cara versi Compose menangani `env_file`; belum diuji (Docker tidak dijalankan). P-INS-03 menjelaskan apa yang harus dilakukan jika hal itu terjadi. | `deploy/docker-compose.offline.yml`, `deploy/README.md` | Konfirmasi dalam AC-AM-05; tandai berkas env sebagai `required: false`, atau buat berkas itu sebelum build |
| OI-29 | Belum diverifikasi | `deploy/docker-compose.coolify.yml` tidak menetapkan kebijakan `restart:` untuk layanan mana pun, dan sumber tidak menjelaskan bagaimana Coolify memulai ulang layanan setelah crash atau setelah host dinyalakan ulang. | `deploy/docker-compose.coolify.yml` | Periksa pada penerapan Coolify; tambahkan `restart: unless-stopped` ke berkas tersebut |
| OI-30 | Ketidaksesuaian | P-CFG-02 membuat `compose.site.yaml` di root checkout, dan `.gitignore` tidak mengecualikannya, sehingga pada host yang dikonfigurasi seperti panduan ini, pemeriksaan HC-20 "`git status --short` kosong sebelum build" mencantumkan berkas tersebut. | `.gitignore`, `compose.yaml` | Ubah kalimat HC-20 agar mengizinkan `compose.site.yaml`, atau tambahkan berkas itu ke `.gitignore` |

## Lampiran E. Catatan verifikasi

### E.1 Verifikasi dokumen yang dilakukan

| Tanggal | Metode | Ruang lingkup | Hasil |
|---|---|---|---|
| 2026-11-15 | Pemeriksaan dokumen atas setiap pernyataan terhadap sumber pada commit `814d332` | Seluruh dokumen | Selesai, pengecualian dicantumkan di Lampiran D |
| 2026-11-15 | Pengaturan diekstrak dari `api/app/config.py` dengan `ast` Python; skrip cakupan (Lampiran A) | §5.2 | 77 dari 77; status keluar 0 |
| 2026-11-15 | Matriks izin dihasilkan dari `api/app/rbac.py` dengan `ast` Python, lalu dibandingkan dengan skrip (E.2) | §6.1 | Cocok |
| 2026-11-15 | Pencarian `raise RuntimeError` dan `raise SystemExit` di `api/app`, dan variabel wajib (`:?`) di file compose; setiap penolakan saat start-up dipetakan ke entri pemecahan masalah | §11 | Semua terpetakan (AC-AM-03) |
| 2026-11-15 | Label UI disalin dari `web/src/features/` (`users`, `organizations`, `system`, `licensing`, `audit`, `account`, `auth`, `apk`, `scans`), `web/src/lib/nav.ts`, `web/src/lib/labels.ts` dan `web/src/components/layout/AppShell.tsx` | Setiap label tebal | Selesai |
| 2026-11-15 | Pemeriksaan Python yang disematkan di P-OPS-04 dikompilasi dengan `python3 -m py_compile`; nama model dan kolom diperiksa di `api/app/models.py`; tidak dieksekusi (tidak ada instalasi yang berjalan) | P-OPS-04 | Terkompilasi |
| 2026-11-15 | Nama layanan, volume, jaringan dan file dalam perintah diperiksa terhadap `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.coolify.yml` dan `deploy/docker-compose.offline.yml`; Docker tidak dijalankan | Semua perintah | Selesai; konfirmasi secara langsung masih tertunda (AC-AM-04 sampai AC-AM-07) |
| 2026-11-15 | Tinjauan perubahan (delta) untuk commit `4a246de` (menonaktifkan akun mencabut token API-nya) dan `8dd5ece` (mengaktifkan akun mencabut token yang masih dimilikinya dari sebelumnya): `git diff 814d332 8dd5ece -- api web deploy` dibaca (diff tersebut mengubah `api/app/api_tokens.py`, `api/app/routers/users.py`, `api/tests/test_api_tokens.py` dan `web/src/features/users/UsersPage.tsx`, dan tidak mengubah berkas lain di bawah `api`, `web` atau `deploy`); setiap bagian tentang penonaktifan, pengaktifan kembali, dan token API diperiksa terhadap `update_user`, `revoke_all`, `authenticate`, dialog penonaktifan beserta pemberitahuannya, serta uji `test_disabling_a_user_revokes_their_tokens_and_enabling_them_does_not_bring_them_back` dan `test_enabling_an_account_disabled_before_tokens_were_revoked_revokes_them_then`; `python3 tools/docs/check_docs.py --doc AM` dijalankan | Lembar kendali, §1.4, P-INS-01, §6.2, P-USR-03, §6.4, P-USR-09, TS-20 | Selesai; build yang didokumentasikan dipindahkan ke `8dd5ece`; setiap pemeriksaan lulus, dengan peringatan hanya untuk tiga label Coolify; tidak ada butir terbuka yang ditambahkan |

### E.2 Kriteria penerimaan untuk dokumen ini

| ID | Kriteria | Metode | Status | Bukti |
|---|---|---|---|---|
| AC-AM-01 | Ke-77 pengaturan didokumentasikan di §5.2 | Dengan skrip (Lampiran A) | Lulus | 77 dari 77; tidak ada yang hilang, berlebih, atau ganda (Lampiran A.3). Dijalankan ulang oleh tinjauan independen pada 2026-11-15 dengan hasil yang sama |
| AC-AM-02 | Matriks izin di §6.1 sama persis dengan `api/app/rbac.py` | Dengan skrip (di bawah) | Lulus | 19 izin × 5 peran; Admin 19, Lead 15, Tester 8, Developer 6, ClientViewer 3; setiap sel cocok. Dijalankan ulang oleh tinjauan independen pada 2026-11-15 dengan hasil yang sama |
| AC-AM-03 | Setiap penolakan saat start-up di kode memiliki entri pemecahan masalah | Pemeriksaan dokumen, lalu dengan skrip dalam tinjauan independen | Lulus | `create_app`: TS-02 sampai TS-08. `main` milik worker: TS-02 sampai TS-04, TS-09, TS-10. `ExecutorLoop.start` (embedded): TS-09. Validasi pengaturan: TS-11. Variabel wajib compose: TS-01. Migrasi saat start: TS-12. Fallback seed (peringatan, bukan penolakan): TS-13. Tinjauan independen: skrip yang mengurai fungsi-fungsi tersebut dan file compose dengan `ast` dan `re` menemukan setiap pesan penolakan dikutip di §11, setelah TS-01 ditambah variabel milik layanan opsional `mobsf` pada file Coolify |
| AC-AM-04 | Instalasi terhubung secara clean-room oleh seseorang yang tidak menulis panduan ini | Uji langsung pada host baru, mengikuti P-INS-01, P-INS-05 dan P-INS-06 kata demi kata, serta mencatat setiap penyimpangan dan penggunaan disk dan memori yang terukur (OI-12) | Tertunda | — |
| AC-AM-05 | Instalasi air-gapped secara clean-room | Uji langsung: P-INS-03 pada host yang terhubung, P-INS-04 pada host tanpa rute keluar, lalu P-LIC-01 dan P-DEF-03; konfirmasi atau tutup OI-02 | Tertunda | — |
| AC-AM-06 | Latihan pencadangan → penghapusan → pemulihan dengan kredensial yang tetap dapat didekripsi | P-OPS-03, lalu `docker compose down -v`, lalu P-OPS-04: langkah 8 mencetak `0 do not` di setiap baris, log audit menampilkan **Chain intact** dengan setidaknya jumlah entri yang dicatat, dan akun yang sudah ada dapat masuk | Tertunda | — |
| AC-AM-07 | Pemutakhiran dari rilis sebelumnya mengikuti §9.6 | P-OPS-05 dari rilis sebelumnya ke build yang didokumentasikan: `alembic current` berakhir dengan `(head)` dan P-INS-06 lulus | Tertunda | — |
| AC-AM-08 | Tidak ada rahasia di dalam dokumen | Grep dengan skrip (di bawah) | Lulus | Tidak ada material kunci, token, kunci lisensi, string heksadesimal panjang atau penugasan rahasia. Satu-satunya kecocokan sebelum filter terakhir adalah pemeriksaan hardening yang mencari placeholder yang dipublikasikan `change-me…` dan nilai bawaan yang dipublikasikan `riftscope`. Dijalankan ulang oleh tinjauan independen pada 2026-11-15 pada teks bahasa Inggris yang dirakit ulang dan pada teks bahasa Indonesia §7–§11 serta Lampiran A–E: tidak ada keluaran |

Skrip untuk AC-AM-02, dijalankan dari root checkout (status keluar `0` dan `RESULT: matrix matches rbac.py` pada 2026-11-15):

```bash
python3 - <<'EOF'
import ast, sys

tree = ast.parse(open("api/app/rbac.py").read())
enums = {n.name: {s.targets[0].id: s.value.value for s in n.body if isinstance(s, ast.Assign)}
         for n in tree.body if isinstance(n, ast.ClassDef)}
perms, roles = enums["Permission"], enums["Role"]
table = next(n for n in tree.body if isinstance(n, ast.AnnAssign) and n.target.id == "ROLE_PERMISSIONS")
code = {}
for k, v in zip(table.value.keys, table.value.values):
    held = set(perms) if isinstance(v, ast.Name) else {e.attr for e in v.args[0].elts}
    code[roles[k.attr]] = {perms[p] for p in held}

lines = open("docs/admin-manual/ADMIN-MANUAL.en.md").read().splitlines()
head = next(i for i, l in enumerate(lines) if l.startswith("| Permission | Admin |"))
cols = [c.strip() for c in lines[head].strip("|").split("|")][1:6]
doc = {r: set() for r in cols}
rows = 0
for line in lines[head + 2:]:
    if not line.startswith("| `"):
        break
    cells = [c.strip() for c in line.strip("|").split("|")]
    rows += 1
    for role, mark in zip(cols, cells[1:6]):
        if mark == "✓":
            doc[role].add(cells[0].strip("`"))
        elif mark != "—":
            sys.exit(f"unexpected mark {mark!r} in row {cells[0]}")
print(f"permissions in rbac.py: {len(perms)}; rows in the manual: {rows}; roles: {', '.join(cols)}")
ok = rows == len(perms) and set(cols) == set(code)
for role in cols:
    same = doc[role] == code[role]
    ok &= same
    print(f"{role}: {len(code[role])} in code, {len(doc[role])} in manual, {'match' if same else 'DIFFERENT'}")
print("RESULT:", "matrix matches rbac.py" if ok else "MISMATCH")
sys.exit(0 if ok else 1)
EOF
```

Perintah untuk AC-AM-08, dijalankan dari root checkout; perintah ini tidak mencetak apa pun (status keluar `1`) pada 2026-11-15:

```bash
grep -nE -e '-----BEGIN [A-Z ]*(PRIVATE KEY|PUBLIC KEY)-----' -e 'MCowBQYDK2VwAyE[A]' \
  -e 'rs_[A-Za-z0-9_-]{30,}' -e 'RSK1-[0-9A-Z]{5}-' -e 'RSR1-[0-9A-Z]{5}' -e '\b[0-9a-f]{40,}\b' \
  -e '(PASSWORD|SECRET|SECRET_KEY|API_KEY)=[^<"` ]+' docs/admin-manual/ADMIN-MANUAL.en.md \
  | grep -v -e "=change-me'" -e "=riftscope\$'"
```

### E.3 Tinjauan independen

| Tanggal | Peninjau | Ruang lingkup | Hasil |
|---|---|---|---|
| 2026-11-15 | Tinjauan independen berbantuan AI (Claude Code) | Bagian A (lembar kendali, §1–§6): sekitar 680 klaim, termasuk 224 baris tabel referensi (ke-77 pengaturan dan matriks izin 19 × 5), 90 langkah prosedur, 71 perintah, 98 label tebal, dan sekitar 200 klaim naratif; ke-229 path yang dikutip dapat ditemukan | 27 dikoreksi; 4 butir terbuka ditambahkan (OI-27 sampai OI-30) |
| 2026-11-15 | Tinjauan independen berbantuan AI (Claude Code) | Hanya bagian B (§7–§11, Lampiran A–E), terhadap kode pada commit `814d332`: 16 tabel referensi (158 baris), 92 label UI tebal, 148 pesan yang dikutip, 102 perintah, 70 klaim naratif dan 16 dari 23 butir terbuka warisan; Lampiran A, pemeriksaan AC-AM-02 dan AC-AM-08 serta pemeriksaan baru atas penolakan saat start-up (AC-AM-03) dijalankan; 20 frasa tebal yang bukan label UI dijadikan teks biasa | `586` klaim diperiksa, `31` dikoreksi, `3` butir terbuka ditambahkan |
