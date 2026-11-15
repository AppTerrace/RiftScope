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
- Batas hanya menghentikan penambahan. Tidak ada yang sudah ada yang dihapus atau dikunci ketika lisensi berakhir atau batas diturunkan; data tetap dapat dibaca dan diekspor.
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

Update Server juga menerbitkan `remediation-kb` dan `taxonomy`; build ini tidak membacanya dan menolaknya sebagai `unsupported`. Jika tidak ada paket yang terpasang, aturan yang tertanam dalam kode yang berlaku. Perubahan yang dibuat operator sendiri pada aturan header tetap berlaku di atas pembaruan vendor; field yang diubah oleh keduanya ditandai **Vendor changed since your override**.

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

Sebuah pemeriksaan, manual maupun otomatis: mendaftarkan instalasi jika belum memiliki token instans (memakai satu kuota instalasi milik lisensi); meminta lisensi lagi, sehingga perpanjangan tiba tanpa file; mengambil katalog bertanda tangan berisi apa yang boleh diterima oleh lisensi, kanal dan versi RiftScope ini, termasuk rilis yang ditarik; menerapkan penarikan; mengunduh yang baru, dengan setiap file dicocokkan terhadap ukuran dan hash dalam katalog; memasang setiap paket dengan semua pemeriksaan yang sama seperti impor; lalu melaporkan versi yang terpasang dan kode penolakan. Katalog harus terverifikasi terhadap kunci vendor tepercaya dan menyebut lisensi serta instalasi ini. Permintaan membawa lisensi (saat mendaftar), ID instalasi beserta tokennya, versi RiftScope, versi paket yang terpasang, kode penolakan, dan keterangan apakah pemeriksaan berjalan otomatis; tidak pernah target, host, pemindaian, temuan, atau pengguna. Pembaruan yang gagal atau ditolak tidak mengubah apa pun yang sedang digunakan.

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

