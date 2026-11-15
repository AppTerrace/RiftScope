# Panduan Pengguna RiftScope (User Manual, UM)

| Kolom | Nilai |
|---|---|
| ID Dokumen | RS-UM |
| Judul | Panduan Pengguna RiftScope |
| Produk | RiftScope |
| Build yang didokumentasikan | `AppTerrace/RiftScope` commit `8dd5ece` (2026-11-15) |
| Versi dokumen | 0.9 |
| Status | Draf untuk ditinjau: belum disetujui |
| Tanggal | 2026-11-15 |
| Klasifikasi | Pelanggan: dapat didistribusikan kepada pengguna berlisensi |
| Pemilik | Pemilik produk (akan dikonfirmasi) |
| Bahasa | Bahasa Indonesia, terjemahan dari `USER-MANUAL.en.md` versi 0.9. Jika terdapat perbedaan penafsiran, versi bahasa Inggris yang berlaku. |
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
| Tinjauan kegunaan | | | |
| Disetujui oleh | | | |

## Daftar isi

1. Pendahuluan
2. Memulai
3. Proyek dan organisasi
4. Target dan otorisasi
5. Pemindaian
6. Temuan
7. Analisis aplikasi seluler (APK)
8. Bantuan AI
9. Laporan dan dokumen
10. Bekerja sebagai client viewer
11. Akun Anda
12. Pemecahan masalah dan FAQ
- Lampiran A. Pintasan keyboard
- Lampiran B. Referensi tingkat keparahan dan status
- Lampiran C. Matriks peran dan tugas
- Lampiran D. Glosarium
- Lampiran E. Butir terbuka
- Lampiran F. Catatan verifikasi

## 1. Pendahuluan

### 1.1 Tujuan

Panduan ini menjelaskan cara menyelesaikan pekerjaan sehari-hari Anda di RiftScope, platform web untuk uji penetrasi (penetration testing) dan asesmen keamanan yang *telah diotorisasi*. Setiap tugas menyebutkan siapa yang dapat melakukannya, kondisi yang harus terpenuhi sebelum Anda mulai, langkah-langkahnya, dan apa yang Anda lihat jika tugas itu berhasil.

RiftScope terkadang menolak suatu tindakan: pemindaian yang tidak mau dimulai, tombol yang tidak tampil, atau surat yang tidak dapat Anda setujui. Penolakan ini adalah fitur keselamatan. Panduan ini menjelaskan setiap penolakan, sehingga Anda tahu mengapa sistem menolak dan apa yang perlu dilakukan selanjutnya.

**Sumber:** `README.md` (introduction, Non-negotiable invariants)

### 1.2 Untuk siapa panduan ini

| Pembaca | Yang Anda lakukan di RiftScope | Mulai dari |
|---|---|---|
| Lead | Membuka proyek, mendaftarkan target, membuktikan kepemilikan, menyimpan Rules of Engagement, menyetujui pemindaian, melakukan triase temuan, memutuskan usulan AI | §2.4, bab 3 sampai 6 |
| Tester | Merencanakan dan menjalankan pemindaian, mencatat temuan manual, menguji ulang perbaikan, membuat laporan | §2.4, bab 5 dan 6 |
| Developer | Melakukan triase dan memperbaiki temuan, mengklaim perbaikan, meminta usulan dari AI | §2.4, bab 6 |
| Client viewer | Membaca proyek, temuan, dan laporan organisasi Anda | Bab 10 |
| Admin | Semua hal di atas, ketika Anda sendiri menggunakan aplikasi | Panduan ini untuk pekerjaan di aplikasi; RS-AM untuk administrasi |

Administrasi (instalasi, konfigurasi, akun pengguna, organisasi, lisensi, pembaruan definisi, kanal notifikasi, dan perubahan konfigurasi pemindaian) dibahas dalam Panduan Administrator RiftScope, [RS-AM](../admin-manual/ADMIN-MANUAL.en.md).

**Sumber:** `api/app/rbac.py` (`Role`, `ROLE_PERMISSIONS`)

### 1.3 Ruang lingkup

Panduan ini mencakup aplikasi web sebagaimana dilihat oleh pengguna yang sudah masuk: proyek, target, verifikasi kepemilikan, Rules of Engagement, pemindaian, jadwal, temuan, analisis aplikasi seluler, usulan AI, laporan, dokumen, pengalaman sebagai client viewer, dan akun Anda sendiri.

Panduan ini tidak mencakup:

- pemasangan, konfigurasi, pemutakhiran (upgrade), atau pencadangan RiftScope (RS-AM §4, §5, dan §9);
- akun pengguna, peran, dan organisasi klien (RS-AM §6);
- lisensi dan aktivasi (RS-AM §7);
- pembaruan definisi dan bundel luring (offline) (RS-AM §8);
- perubahan konfigurasi pemindaian, preset, dan kanal notifikasi (RS-AM §5);
- REST API secara mendalam. Token API hanya dibahas sebatas cara membuat dan mencabutnya (§11.2).

**Sumber:** `web/src/lib/nav.ts` (`NAV`), `web/src/App.tsx`

### 1.4 Versi yang didokumentasikan

Panduan ini menjelaskan RiftScope pada commit `8dd5ece` dari `AppTerrace/RiftScope` (2026-11-15). Bilah sisi (sidebar) build ini menampilkan `v0.1` di samping logo kata (wordmark) RiftScope.

Beberapa fitur bergantung pada *edisi* instalasi Anda (Community, Standard, Professional, atau Enterprise). Fitur yang tidak termasuk dalam edisi Anda tetap terlihat tetapi dinonaktifkan, dengan penanda kecil yang menyebutkan edisi yang menambahkannya (misalnya "Standard") dan catatan yang diawali nama fitur tersebut, misalnya *API tokens need Standard or above. This install runs Community.* Tugas-tugas dalam panduan ini menyebutkan fitur yang diperlukan pada bagian **Sebelum memulai**.

| Fitur | Edisi terendah yang mencakupnya |
|---|---|
| Pemindaian dengan pemeriksaan bawaan, triase, uji ulang, laporan (dengan tanda air/watermark) | Community |
| Pemindaian terautentikasi, Nuclei, pemindaian pasif ZAP, pengujian destruktif, pemindaian terjadwal, token API, notifikasi, laporan tanpa tanda air | Standard |
| Pemindaian Focus dan katalog fungsi, sinkronisasi pelacak isu (issue tracker), usulan AI berbasis model, akun client viewer | Professional |
| Analisis aplikasi seluler | Enterprise, atau add-on (modul tambahan) Mobile untuk Standard dan Professional |

Permintaan yang ditolak oleh lisensi dijelaskan di TS-23. Tanpa lisensi yang berlaku, instalasi berjalan sebagai Community. Gerbang otorisasi, kill switch (penghenti darurat), setiap kontrol keselamatan lainnya, dan proses masuk tidak pernah dinonaktifkan oleh lisensi. Lisensi dijelaskan dalam RS-AM §7.

**Sumber:** `api/app/entitlements.py` (`Feature`, `FEATURE_LABELS`, `EDITION_FEATURES`, `_feature_message`), `web/src/features/licensing/EditionBadge.tsx`, `web/src/features/licensing/editions.ts` (`featureReason`), `web/src/components/layout/AppShell.tsx`, `README.md` (Licensing)

### 1.5 Cara menggunakan panduan ini

- Bab 3 sampai 11 mengikuti urutan pekerjaan nyata: membuka proyek, mendaftarkan target, membuktikan kepemilikan dan menyimpan Rules of Engagement, merencanakan dan menyetujui pemindaian, memantaunya, melakukan triase temuan, menganalisis aplikasi seluler, menggunakan AI, dan menyerahkan laporan. Judul bab mengikuti kerangka tetap perangkat dokumen; bagian dan tugas di dalamnya dinamai menurut tujuan yang ingin Anda capai.
- Setiap tugas memiliki ID seperti `T-SCN-03`. Lampiran C mencantumkan setiap tugas beserta peran yang dapat melakukannya.
- **Siapa yang dapat melakukan** menyebutkan peran dan izin (permission) yang diperiksa server. Jika peran Anda tidak memiliki izin tersebut, kontrolnya disembunyikan atau dinonaktifkan, dan server tetap menolak permintaan itu.
- Label yang Anda lihat di layar ditulis dalam huruf tebal, persis seperti yang tampil.
- Pesan galat (error) dikutip persis. Bab 12 mencantumkannya beserta penyebab dan solusinya (`TS-NN`).
- Versi ini tidak memuat tangkapan layar. Setiap tugas menyebutkan letak kontrol di halaman.

**Sumber:** `docs/scan-flow.md`

### 1.6 Penggunaan yang diotorisasi

RiftScope hanya untuk pengujian yang telah diotorisasi. Pemindaian tanpa izin melanggar hukum. Produk menegakkan hal ini dengan empat cara yang tidak dapat dinonaktifkan oleh pengguna mana pun:

1. *Hanya target yang berizin.* Tidak ada yang dipindai sebelum kepemilikan target diverifikasi dan Rules of Engagement (RoE), aturan pelaksanaan pengujian, yang telah ditandatangani tersimpan untuk proyeknya, di dalam jendela otorisasi proyek (bab 4).
2. *AI mengusulkan, manusia menyetujui, mesin bertindak.* AI tidak pernah mengirim lalu lintas ke target (bab 8).
3. *Non-destruktif secara bawaan (default).* Pengujian yang mengubah data dan pengujian brute force memerlukan persetujuan ikut serta (opt-in) yang terpisah dan eksplisit, pada proyek dan pada pemindaian (§5.9).
4. *Ruang lingkup ditegakkan di bawah pemindai.* Kebijakan lalu lintas keluar (egress policy), yang diterapkan oleh klien pemindaian dan oleh proxy keluar (egress proxy), membatasi mesin pemindai: mesin tidak dapat menjangkau apa pun di luar ruang lingkup pengujian (scope) target (§5.2).

Halaman masuk mengulang hal ini: "Sessions are recorded · Unauthorized testing is illegal". Proses masuk, persetujuan, dan setiap tindakan dengan hak istimewa lainnya dicatat dalam log audit.

**Sumber:** `README.md` (Non-negotiable invariants), `web/src/features/auth/LoginPage.tsx`, `api/app/gate.py`, `api/app/scanning/policy.py`

## 2. Memulai

### 2.1 Masuk dan keluar

Administrator membuatkan akun Anda dan memberi tahu metode masuk yang digunakan instalasi Anda: email dan kata sandi, single sign-on (SSO) melalui penyedia identitas Anda, atau keduanya. Halaman masuk hanya menampilkan metode yang diaktifkan.

Hal-hal yang perlu diketahui tentang sesi:

- Secara bawaan, sesi berlaku 8 jam sejak masuk; administrator dapat mengubahnya (RS-AM §5). Ketika sesi berakhir, RiftScope menampilkan "Your session ended" dan membawa Anda ke halaman masuk (TS-05). Setelah masuk kembali, Anda kembali ke halaman tempat Anda berada sebelumnya.
- Mengganti kata sandi mengakhiri sesi Anda yang lain (Anda tetap masuk di tempat Anda menggantinya). Perubahan peran atau organisasi Anda, penonaktifan akun Anda, dan tindakan keluar mengakhiri semua sesi Anda. Penonaktifan juga mencabut token API Anda, dan token itu tetap dicabut jika akun Anda diaktifkan kembali (§11.2).
- Setelah kata sandi salah dimasukkan berulang kali, akun Anda dikunci untuk sementara (secara bawaan, 10 kali percobaan yang salah mengunci akun selama 15 menit). Akun yang terkunci memberikan jawaban yang persis sama dengan kata sandi yang salah, sehingga pesannya tidak memberi tahu siapa pun bahwa akun tersebut ada atau sedang terkunci.

#### T-GS-01 Masuk dengan email kerja dan kata sandi

**Siapa yang dapat melakukan:** Semua orang (tidak memerlukan izin).
**Sebelum memulai:** Anda memiliki akun dengan kata sandi, dan masuk dengan kata sandi diaktifkan.

1. Buka alamat RiftScope yang diberikan administrator. Halaman **Sign in to RiftScope** terbuka.
2. Di **Work email**, ketik alamat email Anda.
3. Di **Password**, ketik kata sandi Anda. Jika Caps Lock aktif, kolom tersebut menampilkan "Caps Lock is on".
4. Opsional: untuk memeriksa apa yang Anda ketik, pilih tombol mata di dalam kolom (**Show password**).
5. Pilih **Sign in**.

**Hasil:** Halaman **Overview** terbuka (atau halaman yang tadinya ingin Anda buka). Nama dan peran Anda tampil di bagian bawah bilah sisi.
**Jika terjadi masalah:** lihat TS-01 dan TS-02.
**Sumber:** `web/src/features/auth/LoginPage.tsx`, `api/app/routers/auth.py` (`login`, `change_password`), `api/app/routers/users.py` (`update_user`), `api/app/api_tokens.py` (`revoke_all`), `api/app/config.py` (`max_failed_logins`, `lockout_minutes`, `session_ttl_minutes`), `web/src/main.tsx`

#### T-GS-02 Masuk dengan single sign-on

**Siapa yang dapat melakukan:** Semua orang (tidak memerlukan izin).
**Sebelum memulai:** SSO telah dikonfigurasi untuk instalasi Anda. Akun client viewer harus sudah ada: SSO tidak pernah membuatnya secara otomatis.

1. Buka alamat RiftScope. Halaman **Sign in to RiftScope** terbuka.
2. Pilih tombol yang diawali **Continue with** dan diikuti nama penyedia identitas Anda. Tombol ini adalah tombol pertama pada formulir.
3. Masuklah di penyedia identitas Anda seperti biasa.

**Hasil:** Anda kembali ke RiftScope dalam keadaan sudah masuk, di halaman yang meminta Anda masuk.
**Jika terjadi masalah:** halaman masuk menampilkan alasannya dalam kotak merah; lihat TS-03.
**Sumber:** `web/src/features/auth/LoginPage.tsx` (`SSO_ERRORS`), `web/src/lib/nav.ts` (`stashSsoReturn`), `api/app/routers/oidc.py`

#### T-GS-03 Keluar

**Siapa yang dapat melakukan:** Semua orang (tidak memerlukan izin).
**Sebelum memulai:** Anda sudah masuk.

1. Di bagian bawah bilah sisi, pilih nama Anda untuk membuka **Account menu**.
2. Pilih **Sign out**.

**Hasil:** Halaman masuk terbuka. Keluar mengakhiri sesi Anda di semua perangkat, tidak hanya di peramban ini.
**Sumber:** `web/src/components/layout/AppShell.tsx`, `api/app/routers/auth.py` (`logout`), `web/src/features/auth/AuthContext.tsx`

### 2.2 Menavigasi aplikasi

*Tata letak layar.* Setiap halaman memiliki bingkai yang sama:

- *Bilah sisi* (kiri): logo kata RiftScope, tombol **Search…** yang membuka menu perintah, tautan navigasi dalam empat kelompok (Workspace, Assess, Govern, System), dan di bagian bawah nama serta peran Anda, yang membuka **Account menu**. Pada layar sempit, bilah sisi hanya menampilkan ikon; pada layar lebar Anda dapat menciutkannya dengan tombol di ujung kiri bilah atas (**Collapse sidebar** / **Expand sidebar**) atau dengan `[`.
- *Bilah atas*: jejak navigasi (breadcrumb), misalnya Assess › Projects › Q4 External Assessment, dan di sebelah kanan, tombol **Keyboard shortcuts** serta tombol tema.
- *Kepala halaman*: label kecil di atas judul halaman, deskripsi satu baris, dan tindakan utama halaman di sebelah kanan (misalnya **New project**).
- *Bilah status* (bawah): apakah API merespons dan seberapa cepat, pengingat bahwa ruang lingkupnya "authorized targets only", petunjuk pintasan, edisi Anda, dan peran Anda.
- Pemberitahuan lisensi dapat muncul sebagai strip di bawah bilah atas, misalnya ketika lisensi telah kedaluwarsa dan instalasi berjalan sebagai Community. Administrator yang menanganinya (RS-AM §7); Anda dapat menutupnya dengan **Dismiss license notice**.

*Navigasi.* Anda hanya melihat tautan yang dapat digunakan oleh peran Anda.

| Kelompok | Tautan | Kegunaan | Pintasan | Izin yang diperlukan |
|---|---|---|---|---|
| Workspace | **Overview** | Hal yang menunggu Anda sekarang, kesiapan, akses Anda | `g` `o` | tidak ada |
| Assess | **Projects** | Asesmen dengan ruang lingkup tertentu di bawah RoE yang ditandatangani | `g` `p` | `projects:read` |
| Assess | **Targets** | Setiap target beserta keputusan gerbangnya | `g` `t` | `targets:read` |
| Assess | **Findings** | Melakukan triase, menilai, dan menuntaskan temuan hingga ditutup | `g` `f` | `findings:read` |
| Assess | **Scans** | Merencanakan, menyetujui, dan memantau pemindaian; kill switch | `g` `s` | `targets:read` |
| Assess | **False-positive rules** | Hal yang sudah diketahui sebagai alarm palsu | `g` `x` | `findings:triage` |
| Govern | **Organizations** | Organisasi klien (administrasi, RS-AM §6) | `g` `c` | `orgs:manage` |
| Govern | **Audit log** | Catatan hanya-tambah (append-only) atas tindakan dengan hak istimewa (RS-AM §9) | `g` `a` | `audit:read` |
| Govern | **Users** | Anggota tim, peran, dan akses (RS-AM §6) | `g` `u` | `users:read` |
| System | **Scan configuration** | Apa yang dilakukan setiap pemindaian (hanya-baca kecuali Anda Admin) | `g` `n` | `scans:run` |
| System | **AI Console** | Agen yang hanya mengusulkan dan kotak masuk usulan | `g` `i` | `ai:propose` |
| System | **Licensing & Offline** | Lisensi dan bundel luring (RS-AM §7, §8) | `g` `l` | `system:manage` |
| System | **Notifications** | Kanal webhook dan email (RS-AM §5) | `g` `m` | `system:manage` |
| System | **Design system** | Halaman referensi token dan komponen antarmuka | `g` `d` | tidak ada |

Membuka alamat yang tidak boleh digunakan oleh peran Anda akan membawa Anda kembali ke **Overview**.

**Sumber:** `web/src/lib/nav.ts` (`NAV`, `GROUPS`), `web/src/components/layout/AppShell.tsx`, `web/src/components/layout/StatusBar.tsx`, `web/src/features/licensing/LicenseBanner.tsx`, `web/src/routes/ProtectedRoute.tsx`

#### T-GS-04 Melihat hal yang memerlukan perhatian Anda

**Siapa yang dapat melakukan:** Semua orang (tidak memerlukan izin). Isi halaman bergantung pada izin Anda.
**Sebelum memulai:** Anda sudah masuk.

1. Pilih **Overview** di bilah sisi (atau tekan `g` lalu `o`).
2. Baca empat kotak ringkasan di bagian atas: **Projects** (aktif), **Verified targets**, **Open findings**, dan **Team**. Kotak yang tidak dapat dilihat oleh peran Anda menampilkan tanda pisah dan bertuliskan "Not visible to your role" (kotak **Team** bertuliskan "Visible to leads and admins").
3. Baca panel **Needs attention**. Setiap baris adalah sesuatu yang menunggu tindakan seseorang, dimulai dari yang paling mendesak:
   - "Scanning is halted" ketika kill switch aktif;
   - pemindaian yang menunggu persetujuan;
   - temuan kritis dan tinggi yang belum terselesaikan;
   - perbaikan yang sudah diklaim tetapi belum diuji ulang;
   - jendela proyek yang telah tertutup atau akan tertutup dalam 72 jam;
   - untuk Lead dan Admin: proyek draf yang belum aktif, dan target yang belum diverifikasi.
4. Pilih salah satu baris. Baris itu membuka daftar yang sudah difilter ke butir-butir tersebut, atau membuka proyek yang bersangkutan.

**Hasil:** Anda melihat daftar yang sudah difilter, misalnya halaman **Scans** yang hanya menampilkan rencana yang memerlukan persetujuan. Jika tidak ada yang menunggu, panel bertuliskan "Nothing needs you right now".

Bagian lain halaman menampilkan **Recent scans**, **Authorization chain** (lima syarat yang harus dilewati setiap pemindaian), daftar periksa **Get the workspace ready**, **Your access** (peran dan izin Anda) dan, untuk Lead dan Admin, **Role matrix**.
**Sumber:** `web/src/pages/OverviewPage.tsx` (`NeedsAttention`, `AuthorizationChain`, `Checklist`, `YourAccess`, `RoleMatrix`), `web/src/lib/format.ts` (`windowPhase`)

#### T-GS-05 Melompat ke halaman atau catatan dengan menu perintah

**Siapa yang dapat melakukan:** Semua orang (tidak memerlukan izin). Hasil pencarian hanya memuat catatan yang dapat Anda lihat.
**Sebelum memulai:** Anda sudah masuk.

1. Tekan `Ctrl` `K` (di Mac, `⌘` `K`), atau pilih **Search…** di bagian atas bilah sisi. Menu perintah terbuka dengan kolom pencarian.
2. Ketik sebagian nama halaman, nama proyek, host atau label target, atau judul, CWE, atau CVE temuan. Temuan baru dicari setelah Anda mengetik dua karakter.
3. Telusuri hasil dengan `↑` dan `↓` (`Home` dan `End` melompat ke hasil pertama dan terakhir).
4. Tekan `Enter` untuk membuka hasil yang disorot, atau tekan `Esc` untuk menutup menu.

**Hasil:** Halaman, proyek, target, atau temuan tersebut terbuka. Dengan pencarian kosong, menu mencantumkan halaman-halaman (beserta pintasan `g`-nya), perintah tema (**Light theme**, **Dark theme**, **Match system theme**), dan **Sign out**. Menu menampilkan paling banyak enam proyek, enam target, dan enam temuan per pencarian; jika tidak ada yang cocok, menu bertuliskan "Nothing matches" diikuti kata pencarian Anda.
**Sumber:** `web/src/components/layout/CommandPalette.tsx`, `web/src/lib/useHotkeys.ts`

#### T-GS-06 Berpindah dengan keyboard

**Siapa yang dapat melakukan:** Semua orang (tidak memerlukan izin).
**Sebelum memulai:** Anda sudah masuk, dan tidak ada dialog yang terbuka.

1. Tekan `?` untuk membuka lembar **Keyboard shortcuts**. Lembar ini mencantumkan pintasan umum dan pintasan `G` + huruf untuk setiap halaman yang dapat dibuka oleh peran Anda.
2. Untuk melompat ke suatu halaman, tekan `g`, lalu dalam waktu sekitar satu detik tekan huruf halaman tersebut (misalnya `g` lalu `f` untuk **Findings**).
3. Pada halaman daftar yang memiliki kolom pencarian (**Projects**, **Targets**, **Findings**, **Scans**, serta halaman **Users** dan **Audit log**), tekan `/` untuk menempatkan kursor di kolom pencarian.
4. Untuk menghapus isi pencarian, tekan `Esc` di kolom tersebut.
5. Tekan `[` untuk menciutkan atau melebarkan bilah sisi.

**Hasil:** Halaman atau kolom yang Anda minta mendapat fokus. Pintasan satu tombol tidak berfungsi selama Anda mengetik di suatu kolom atau selama dialog terbuka; `Ctrl`/`⌘` `K` berfungsi di mana saja. Kotak pencarian pada panel **Findings** di halaman target tidak dapat dijangkau dengan `/` (OI-09). Lampiran A mencantumkan setiap pintasan.
**Sumber:** `web/src/lib/useHotkeys.ts`, `web/src/lib/useSearchHotkey.ts`, `web/src/components/ui/SearchInput.tsx`, `web/src/components/layout/ShortcutsDialog.tsx`

#### T-GS-07 Membagikan atau menandai daftar yang sudah difilter

**Siapa yang dapat melakukan:** Semua orang (tidak ada izin tersendiri; Anda memerlukan izin daftar yang Anda bagikan, lihat tabel navigasi di §2.2).
**Sebelum memulai:** Orang yang menerima tautan memiliki akun RiftScope; ia hanya melihat apa yang diizinkan oleh peran dan organisasinya.

1. Buka **Projects**, **Targets**, **Findings**, atau **Scans**.
2. Ketik pencarian dan pilih filter yang Anda inginkan. Alamat di peramban berubah seiring pilihan Anda (misalnya `/findings?status=unresolved&sev=critical`).
3. Di **Findings**, buka sebuah temuan jika Anda ingin membagikan satu temuan itu: ID-nya ditambahkan ke alamat (`?finding=…`).
4. Salin alamat dari bilah alamat peramban.
5. Kirimkan alamat tersebut, atau simpan sebagai penanda (bookmark).

**Hasil:** Siapa pun yang membuka tautan tersebut melihat pencarian dan filter yang sama, serta temuan terbuka yang sama, yang diterapkan pada catatan yang diizinkan oleh peran dan organisasinya sendiri. Memuat ulang halaman mempertahankan filter. Urutan sortir tidak termasuk dalam alamat (OI-01).

| Halaman | Yang disimpan dalam alamat |
|---|---|
| **Projects** | pencarian (`q`), filter status (`status`) |
| **Targets** | pencarian (`q`), filter (`filter`) |
| **Findings** | pencarian (`q`), tingkat keparahan (`sev`), status (`status`), prioritas (`priority`), temuan yang terbuka (`finding`), ukuran halaman (`size`) |
| **Scans** | pencarian (`q`), filter (`filter`) |
| **Scan configuration** | tab yang terbuka (`tab`) |

**Sumber:** `web/src/lib/useQueryState.ts`, `web/src/features/projects/ProjectsPage.tsx`, `web/src/features/targets/TargetsPage.tsx`, `web/src/features/findings/FindingsPage.tsx`, `web/src/features/scans/ScansDashboardPage.tsx`, `web/src/features/system/ScanConfigurationPage.tsx`

### 2.3 Hal yang dapat dilakukan peran Anda

RiftScope memiliki lima peran. Peran bersifat kasar; server memeriksa *izin*, dan aplikasi web menyembunyikan hal yang tidak dapat dilakukan oleh peran Anda. Panel **Your access** di **Overview** mencantumkan izin Anda sendiri. Matriks peran dan izin lengkap ada di RS-AM §6; Lampiran C memetakan setiap tugas dalam panduan ini ke peran yang dapat melakukannya.

| Peran | Singkatnya | Izin utama |
|---|---|---|
| Admin | Semuanya, termasuk administrasi (RS-AM) dan penghapusan proyek | semua izin |
| Lead | Menjalankan asesmen: membuka dan menutup proyek, mendaftarkan dan memverifikasi target, mencatat RoE, merencanakan dan menyetujui pemindaian, melakukan triase temuan, menyetujui usulan AI, menghubungkan pelacak isu, membaca log audit | `projects:manage`, `targets:manage`, `targets:verify`, `scans:run`, `findings:write`, `findings:triage`, `reports:generate`, `ai:approve`, `audit:read` |
| Tester | Melakukan pengujian: merencanakan, menyetujui, dan menghentikan pemindaian, menjalankan jadwal, menguji ulang perbaikan, mencatat temuan manual, membuat laporan, meminta usulan dari AI | `scans:run`, `findings:write`, `reports:generate`, `ai:propose` |
| Developer | Memperbaiki apa yang ditemukan: melakukan triase temuan (status, prioritas, penanggung jawab, tingkat keparahan, positif palsu (false positive), penerimaan risiko), mengajukan isu, meminta usulan dari AI. Tidak dapat menjalankan pemindaian | `findings:triage`, `ai:propose` |
| Client viewer | Membaca proyek, temuan, laporan, dan dokumen satu organisasi. Tidak dapat mengubah apa pun | `projects:read`, `findings:read`, `reports:read` |

Setiap peran kecuali Client viewer dapat membaca proyek, target, pemindaian, temuan, dan laporan; client viewer tidak dapat melihat target maupun pemindaian.

Tiga aturan berlaku untuk setiap peran:

- *Seseorang yang menyetujui.* Menyetujui atau menolak rencana pemindaian atau usulan AI, menyetujui surat yang ditandatangani, jadwal, atau katalog fungsi, menerima risiko, memberikan izin pengujian destruktif, melanjutkan setelah kill switch, mengganti kata sandi, membuat token API, dan menghapus proyek memerlukan orang yang sudah masuk. Token API yang bertindak atas nama Anda ditolak dengan pesan "This action needs a signed-in person: API tokens cannot approve or grant".
- *Client viewer hanya melihat organisasinya.* Client viewer tergabung dalam tepat satu organisasi dan tidak melihat apa pun dari organisasi lain. Peran staf melihat semua organisasi (bab 10).
- *Server yang memutuskan.* Jika suatu kontrol terlihat tetapi permintaan Anda ditolak dengan pesan "Missing permission: …", peran Anda tidak memiliki izin tersebut (TS-04).

**Sumber:** `api/app/rbac.py` (`ROLE_PERMISSIONS`), `api/app/deps.py` (`require`, `require_human`), `api/app/scoping.py`, `web/src/pages/OverviewPage.tsx` (`YourAccess`)

### 2.4 Mulai cepat menurut peran

*Lead: dari kontrak hingga pemindaian pertama*

1. Buka proyek untuk organisasi klien (T-PRJ-01).
2. Tambahkan target yang berada dalam ruang lingkup (T-TGT-01).
3. Buktikan kepemilikan setiap target (T-TGT-02 sampai T-TGT-05). Surat yang ditandatangani memerlukan peninjau kedua (T-TGT-06).
4. Unggah RoE yang telah ditandatangani dan catat siapa penanda tangannya (T-TGT-07), lalu aktifkan proyek (T-TGT-08).
5. Tandai setiap target terverifikasi sebagai siap (T-TGT-09) dan pastikan **Gate** menyatakan target tersebut dapat ditindaklanjuti (actionable) (T-TGT-10).
6. Setujui rencana pemindaian yang dibuat tester Anda (T-SCN-05), dan lakukan triase atas temuan mereka (bab 6).

*Tester: menjalankan dan memantau pemindaian*

1. Buka target yang dapat ditindaklanjuti (T-TGT-10).
2. Buat rencana dengan **Run scan** (T-SCN-03), lalu setujui atau serahkan kepada pemberi persetujuan kedua (T-SCN-05).
3. Pantau di halaman **Scans** dan di detailnya (T-SCN-07). Hentikan jika perlu (T-SCN-08).
4. Catat apa pun yang ditemukan secara manual (T-FND-09); uji ulang perbaikan yang diklaim (T-FND-08); buat laporan (T-RPT-01).

*Developer: memperbaiki dan menutup temuan*

1. Buka **Overview** dan pilih baris temuan yang belum terselesaikan (T-GS-04), atau buka **Findings** yang difilter ke pekerjaan Anda (T-FND-01).
2. Konfirmasikan tingkat keparahan serta atur prioritas dan penanggung jawab (T-FND-02, T-FND-03).
3. Bawa temuan melalui **Start fixing** dan **Claim fix** dengan catatan perbaikan (T-FND-04). Seorang tester mengujinya ulang.

*Client viewer: memantau asesmen Anda*

1. Buka **Projects** untuk melihat proyek organisasi Anda (T-CV-01).
2. Unduh laporan di halaman proyek (T-RPT-03).
3. Buka **Findings** untuk melihat setiap temuan dan status remediasinya (T-CV-02).

*Admin:* gunakan alur Lead untuk pekerjaan di aplikasi. Untuk administrasi, lihat RS-AM.

**Sumber:** `web/src/pages/OverviewPage.tsx` (`Checklist`), `docs/scan-flow.md`

## 3. Proyek dan organisasi

### 3.1 Hubungan organisasi dan proyek

*Organisasi* adalah klien yang Anda ases. Admin membuat organisasi (RS-AM §6). Setiap proyek dimiliki oleh satu organisasi, dan client viewer tergabung dalam tepat satu organisasi.

*Proyek* adalah satu asesmen dengan ruang lingkup tertentu untuk satu organisasi. Proyek memuat:

- *target* yang berada dalam ruang lingkup (bab 4);
- *Rules of Engagement (RoE)* yang telah ditandatangani, beserta siapa yang menandatanganinya dan kapan;
- *jendela otorisasi*: tanggal dan waktu pengujian boleh dimulai dan harus berakhir. Tidak ada yang dipindai sebelum jendela terbuka atau setelah jendela tertutup. Waktu dimasukkan dan ditampilkan dalam zona waktu peramban Anda;
- *tingkat kekritisan* (Low, Medium, High, atau Critical) dan **PIC**, orang penanggung jawab;
- pemindaian, temuan, jadwal, dan laporan dari target-targetnya.

Proyek melewati tiga status:

```mermaid
flowchart LR
    D["Draft"] -- "Activate (RoE diunggah, penanda tangan dan tanggal tercatat)" --> A["Active"]
    D -- "Close" --> C["Closed"]
    A -- "Close" --> C
```

Proyek dimulai sebagai Draft, menjadi Active ketika Lead atau Admin mengaktifkannya dengan RoE yang lengkap, dan dapat ditutup dari kedua status tersebut; proyek yang sudah ditutup tidak pernah dibuka kembali.

| Status | Artinya bagi pekerjaan Anda |
|---|---|
| Draft | Anda dapat menambahkan target, membuktikan kepemilikan, dan mengunggah RoE. Belum ada yang dapat dipindai. |
| Active | Target yang terverifikasi dan siap dapat dipindai selama jendela terbuka. |
| Closed | Asesmen telah selesai. Tidak ada pengujian lagi; target dibekukan; laporan dan temuan tetap dapat dibaca. |

**Sumber:** `api/app/enums.py` (`ProjectStatus`, `Criticality`), `web/src/lib/labels.ts` (`PROJECT_STATUS`, `CRITICALITY`), `api/app/routers/projects.py`, `api/app/gate.py`

### 3.2 Membuka proyek untuk klien

#### T-PRJ-01 Membuka proyek baru

**Siapa yang dapat melakukan:** Admin, Lead (izin `projects:manage`).
**Sebelum memulai:** Organisasi klien sudah ada (Admin menambahkannya di **Organizations**; RS-AM §6). Sepakati jendela otorisasi dengan klien.

1. Pilih **Projects** di bilah sisi.
2. Di kepala halaman, pilih **New project** (kanan atas). Dialog **New project** terbuka.
3. Di **Organization**, pilih klien. Jika daftarnya kosong, kolom tersebut bertuliskan "Add an organization first."
4. Di **Name**, ketik nama proyek, misalnya "Q4 External Assessment".
5. Di **Description**, jelaskan apa yang diases dan alasannya.
6. Di **PIC**, ketik nama orang penanggung jawab.
7. Di **Project criticality**, pilih Low, Medium, High, atau Critical. Nilai bawaannya Medium.
8. Atur **Window opens** (labelnya menampilkan zona waktu Anda). Nilai bawaannya adalah saat ini.
9. Atur **Window closes**. Nilai bawaannya tujuh hari dari sekarang. Waktunya harus setelah waktu pembukaan; jika tidak, kolom tersebut menampilkan "Must be after the window opens."
10. Pilih **Create project**.

**Hasil:** Pesan "<name> created as draft" muncul bersama "Upload the signed RoE, then activate it.", dan halaman proyek baru terbuka dengan status **Draft**.

> **Catatan:** Aplikasi web tidak memungkinkan Anda mengubah nama, deskripsi, PIC, tingkat kekritisan, atau jendela proyek setelah proyek dibuat (OI-03). Periksa semuanya sebelum Anda memilih **Create project**.

**Berikutnya:** tambahkan target (T-TGT-01).
**Jika terjadi masalah:** lihat TS-06.
**Sumber:** `web/src/features/projects/ProjectsPage.tsx` (`CreateProjectDialog`), `api/app/routers/projects.py` (`create_project`)

### 3.3 Menemukan proyek dan membaca keadaannya

#### T-PRJ-02 Menemukan proyek dan memeriksa jendelanya

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer, Client viewer (izin `projects:read`).
**Sebelum memulai:** Akun Anda boleh melihat organisasi proyek tersebut (client viewer hanya melihat organisasinya sendiri).

1. Pilih **Projects** di bilah sisi (atau tekan `g` lalu `p`).
2. Untuk mempersempit daftar, ketik di **Search project or organization**, atau pilih status di atas tabel: **All**, **Active**, **Draft**, atau **Closed**. Masing-masing menampilkan jumlah proyek yang dimuatnya.
3. Pilih baris proyek. Halaman proyek terbuka.
4. Baca bagian kepala: nama proyek, statusnya, dan organisasinya.
5. Di kolom kanan, baca panel **Details**: **Criticality**, **Window opens**, **Window closes** (dalam zona waktu Anda; arahkan penunjuk ke suatu waktu untuk melihatnya dalam UTC), dan **Window state** (**Open now**, **Not yet open**, atau **Closed**).

**Hasil:** Anda tahu apakah pengujian dapat dilakukan sekarang. Halaman proyek juga menampilkan panel **Targets** (tidak untuk client viewer), panel **Reports**, panel **Rules of Engagement**, panel **Destructive testing** dan, bagi yang mengelola proyek atau melakukan triase atas temuannya, panel **Issue tracker**.

Anda hanya melihat proyek dari organisasi yang boleh Anda lihat: client viewer hanya melihat proyek organisasinya sendiri (bab 10).
**Sumber:** `web/src/features/projects/ProjectsPage.tsx`, `web/src/features/projects/ProjectDetailPage.tsx`, `api/app/scoping.py` (`visible_projects`)

### 3.4 Mengakhiri atau menghapus proyek

#### T-PRJ-03 Menutup proyek di akhir asesmen

**Siapa yang dapat melakukan:** Admin, Lead (izin `projects:manage`).
**Sebelum memulai:** Pengujian telah selesai. Buat laporan akhir terlebih dahulu jika Anda ingin laporan tersebut menunjukkan keadaan akhir (bab 9); laporan tetap tersedia setelah proyek ditutup.

> **Peringatan:** Penutupan tidak dapat dibatalkan. Semua target langsung keluar dari ruang lingkup, dan pemindaian yang sedang berjalan di proyek tersebut berhenti pada permintaan berikutnya.

1. Buka halaman proyek.
2. Di bagian kepala, pilih **Close**. Dialog **Close project?** terbuka dan bertuliskan "No further testing will be possible. This can't be reopened."
3. Pilih **Close project**.

**Hasil:** Pesan "Project closed" muncul dan status berubah menjadi **Closed**. Kontrol **Activate**, **Close**, **Add targets**, dan unggah RoE menghilang; temuan, laporan, dan dokumen tetap dapat dibaca.
**Sumber:** `web/src/features/projects/ProjectDetailPage.tsx` (`CloseButton`), `api/app/routers/projects.py` (`close_project`)

#### T-PRJ-04 Menghapus proyek

**Siapa yang dapat melakukan:** Admin (izin `projects:delete`). Hanya orang yang sudah masuk.
**Sebelum memulai:** Tidak ada pemindaian atau analisis aplikasi dari proyek tersebut yang sedang berjalan atau mengantre.

> **Peringatan:** Penghapusan bersifat permanen. Proyek dihapus beserta target, pemindaian, temuan, laporan, jadwal, usulan AI, dan dokumennya, termasuk RoE yang telah ditandatangani. Log audit menyimpan catatan proyek dan penghapusannya. Lead dapat menutup proyek tetapi tidak pernah dapat menghapusnya.

1. Buka halaman proyek.
2. Di bagian kepala, pilih **Delete**. Dialog **Delete this project?** terbuka dan mencantumkan apa saja yang akan dihapus.
3. Di kolom konfirmasi (labelnya meminta Anda mengetik nama proyek untuk konfirmasi), ketik nama tersebut dengan tepat.
4. Pilih **Delete project**.

**Hasil:** Pesan "Project deleted" muncul dan daftar **Projects** terbuka tanpa proyek tersebut.
**Jika terjadi masalah:** lihat TS-07.
**Sumber:** `web/src/features/projects/DeleteProjectDialog.tsx`, `api/app/routers/projects.py` (`delete_project`), `api/app/rbac.py` (`PROJECTS_DELETE`)

## 4. Target dan otorisasi

### 4.1 Cara gerbang otorisasi memutuskan

*Target* adalah satu aset dalam ruang lingkup proyek: aplikasi web, API, atau host, yang dinyatakan sebagai IP, IP:port, nama host, atau URL. (Aplikasi seluler juga merupakan target, tetapi dianalisis dari berkasnya, tidak pernah melalui jaringan; lihat bab 7.)

Sebelum apa pun mengirim lalu lintas ke suatu target, RiftScope mengajukan satu pertanyaan: apakah target ini *dapat ditindaklanjuti* (actionable)? Pemeriksaan ini disebut *gerbang otorisasi*. Target dapat ditindaklanjuti hanya jika semua kondisi berikut terpenuhi:

1. kepemilikannya *terverifikasi* (§4.3) dan target telah ditandai *siap* (T-TGT-09);
2. proyeknya *aktif*, dengan RoE yang telah ditandatangani tersimpan (§4.4);
3. saat ini berada di dalam *jendela otorisasi* proyek.

```mermaid
flowchart LR
    T["Target ditambahkan (Unverified)"] --> V["Kepemilikan terverifikasi"]
    V --> R["Ditandai siap"]
    P["Proyek aktif, RoE bertanda tangan tersimpan"] --> G{"Di dalam jendela?"}
    R --> G
    G -- "ya" --> OK["Dapat ditindaklanjuti: pemindaian diizinkan"]
    G -- "tidak" --> L["Terkunci"]
```

Target menjadi dapat ditindaklanjuti hanya jika kepemilikannya terverifikasi, target ditandai siap, proyeknya aktif dengan RoE yang telah ditandatangani, dan jendela sedang terbuka; jika tidak, target terkunci.

Ketika gerbang menolak, gerbang menyebutkan alasannya dengan kata-kata berikut: "Target is not marked ready", "Target ownership is not verified", "Project is not active", "No signed Rules of Engagement on file", "Before the authorization window opens", "After the authorization window has closed". Untuk aplikasi seluler, gerbang menyatakan "A mobile app is analysed from its APK; it is not scanned over the network".

*Mengapa cara kerjanya demikian.* Gerbang menjaga setiap pengujian tetap berada di dalam otorisasi tertulis yang Anda pegang: bukti bahwa pemilik menguasai aset tersebut, perjanjian bertanda tangan tentang apa yang boleh diuji, dan waktu yang disepakati. Gerbang ditanyakan lagi ketika rencana disetujui, ketika pemindaian dimulai, dan setiap beberapa detik selama pemindaian berjalan. Jika jendela tertutup, proyek ditutup, atau verifikasi dicabut, pemindaian yang sedang berjalan berhenti pada permintaan berikutnya dan menyimpan apa yang telah ditemukannya.

**Sumber:** `api/app/gate.py` (`evaluate_target`), `docs/scan-flow.md` (section 1), `api/app/routers/targets.py` (`target_gate`)

### 4.2 Menambahkan target dalam ruang lingkup

#### T-TGT-01 Menambahkan target ke proyek

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:manage`).
**Sebelum memulai:** Proyek belum ditutup. Batas target aktif edisi Anda belum tercapai.

1. Buka halaman proyek.
2. Di panel **Targets** (kolom kiri), pilih **Add targets** di kanan atas panel. Dialog **Add targets** terbuka.
3. Di **Type**, pilih **Web app**, **API**, atau **Host**. (**Mobile app** untuk aplikasi Android; lihat T-APK-01.)
4. Di bawah **Scheme for bare IPs and hosts**, pilih **https://** atau **http://**. Pilihan ini berlaku untuk baris tanpa skema.
5. Di **Targets**, tempelkan satu target per baris: IP, IP:port, nama host, atau URL lengkap, yang boleh diikuti label (misalnya `10.0.0.5  db-server`). Baris yang diawali `#` diabaikan. Paling banyak 256 baris per tempelan.
6. Baca pratinjau di bawah kolom. Setiap baris menampilkan **Ready to add**, **Repeated** (sama dengan baris sebelumnya), **Already here** (sudah menjadi target di proyek ini), atau **Invalid** (beserta alasannya). Suatu baris juga dapat membawa peringatan, misalnya bahwa pemindaian alamat privat diblokir kecuali proyek mengizinkan IP privat.
7. Pilih **Add targets**. Tombol tersebut menampilkan jumlah baris yang akan ditambahkan.

**Hasil:** Pesan "Added N targets" muncul bersama "Verify ownership before marking them ready." Target-target tersebut tampil di panel **Targets** dengan status verifikasi **Unverified**.

> **Catatan:** Pemindaian alamat privat, loopback, link-local, dan alamat yang dicadangkan, serta alamat metadata cloud, ditolak kecuali proyek mencatat bahwa RoE mengotorisasinya. Aplikasi web tidak memiliki kontrol untuk pengaturan ini (OI-02); hubungi administrator Anda.

**Berikutnya:** buktikan kepemilikan setiap target (§4.3).
**Jika terjadi masalah:** lihat TS-10.
**Sumber:** `web/src/features/targets/AddTargetsDialog.tsx`, `api/app/routers/targets.py` (`bulk_create_targets`, `_address_warning`), `api/app/schemas.py` (`MAX_BULK_TARGETS`), `api/app/scanning/policy.py`

### 4.3 Membuktikan bahwa Anda berwenang menguji target

Verifikasi kepemilikan membuktikan bahwa pihak yang menguasai aset telah menyetujui pengujian. Ada tiga metode. Semuanya terdapat di panel **Verification** pada halaman target (kolom kanan, berlabel "Ownership"), di bawah **Verification method**: **DNS TXT**, **Well-known**, dan **Letter**.

| Metode | Yang Anda perlukan | Menyentuh aplikasi? |
|---|---|---|
| **DNS TXT** | Pemilik menambahkan record TXT ke DNS target. Tidak tersedia untuk IP polos, yang tidak memiliki nama DNS. | Tidak: RiftScope hanya mencari record tersebut. |
| **Well-known** | Pemilik menyajikan token di `/.well-known/riftscope-challenge.txt` pada target. | Hanya untuk membaca satu berkas itu. |
| **Letter** | Surat otorisasi yang ditandatangani dan disetujui oleh peninjau kedua. | Tidak. |

Untuk membuka halaman target: buka proyeknya dan pilih target di panel **Targets**, atau pilih target tersebut di halaman **Targets**.

**Sumber:** `api/app/verification.py`, `web/src/features/targets/TargetVerificationPanel.tsx`, `web/src/lib/labels.ts` (`VERIFICATION_METHOD`)

#### T-TGT-02 Membuktikan kepemilikan dengan record DNS TXT

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:verify`).
**Sebelum memulai:** Target memiliki nama host (bukan IP polos), dan Anda dapat meminta pemilik DNS-nya menambahkan record.

1. Buka halaman target.
2. Di panel **Verification**, pilih **DNS TXT**.
3. Salin **Record name** dengan tombol salinnya. Bentuknya `_riftscope.<host>`.
4. Salin **Record value** dengan tombol salinnya. Nilainya diawali `riftscope-site-verification=`.
5. Minta pemilik DNS menerbitkan record TXT dengan nama dan nilai tersebut, lalu tunggu hingga record terbit.
6. Pilih **Check DNS record**.

**Hasil:** Pesan "Ownership verified" muncul bersama nama host, status panel berubah menjadi **Verified**, dan panel menampilkan metode serta tanggalnya. Setiap percobaan, gagal maupun berhasil, tercantum di bawah **History**.
**Jika terjadi masalah:** status menjadi **Check failed**; lihat TS-08.
**Sumber:** `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/targets.py` (`verify_dns`, `_run_check`), `api/app/verification.py` (`check_dns_txt`)

#### T-TGT-03 Membuktikan kepemilikan dengan berkas pada target

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:verify`).
**Sebelum memulai:** Pemilik dapat menempatkan berkas di server web target, dan target menjawab RiftScope melalui jaringan.

1. Buka halaman target.
2. Di panel **Verification**, pilih **Well-known**.
3. Salin **File URL** dengan tombol salinnya.
4. Salin **File contents** dengan tombol salinnya.
5. Minta pemilik menyajikan teks tersebut persis di URL tersebut.
6. Pilih **Fetch and check file**.

**Hasil:** "Ownership verified" muncul dan status berubah menjadi **Verified**.

> **Catatan:** Pengambilan berkas mengikuti aturan alamat yang sama dengan pemindaian: target di alamat privat gagal dalam pemeriksaan ini kecuali proyek mengizinkan alamat privat (OI-02). Gunakan surat sebagai gantinya.

**Jika terjadi masalah:** lihat TS-08.
**Sumber:** `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/targets.py` (`verify_well_known`), `api/app/verification.py` (`check_well_known`, `WELL_KNOWN_PATH`)

#### T-TGT-04 Membuktikan kepemilikan dengan surat yang ditandatangani

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:verify`).
**Sebelum memulai:** Anda memiliki surat otorisasi yang telah ditandatangani dalam bentuk berkas PDF, PNG, JPEG, atau teks biasa berukuran paling besar 15 MB. Seorang peninjau kedua harus menyetujuinya (T-TGT-06).

1. Buka halaman target.
2. Di panel **Verification**, pilih **Letter**.
3. Gunakan kolom berkas (**Authorization letter**) untuk memilih surat. Unggahan dimulai segera setelah Anda memilih berkas.

**Hasil:** "Letter uploaded" muncul bersama "Awaiting a second reviewer." Status berubah menjadi **Awaiting review**, dan panel menampilkan "A signed letter is awaiting review." dengan **View letter**.
**Jika terjadi masalah:** lihat TS-11.
**Sumber:** `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/targets.py` (`upload_letter`), `api/app/documents.py`

#### T-TGT-05 Mencakup beberapa target dengan satu surat yang ditandatangani

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:verify`).
**Sebelum memulai:** Surat tersebut menyebutkan semua target yang dicakupnya. Proyek belum ditutup.

1. Buka halaman proyek.
2. Di panel **Targets**, centang kotak setiap target belum terverifikasi yang dicakup surat tersebut. Kotak centang di kepala tabel memilih setiap target belum terverifikasi di halaman itu.
3. Pada bilah alat yang muncul di atas tabel, pilih **Verify with letter**. Dialog **Verify with one letter** terbuka dan mencantumkan target-target di bawah "Covers".
4. Di **Signed letter**, pilih berkasnya (PDF, PNG, JPEG, atau teks biasa).
5. Pilih tombol unggah. Labelnya menyebutkan jumlah target ("Upload for <n> targets").

**Hasil:** "Letter uploaded" muncul. Setiap target berstatus **Awaiting review**, dan panel **Targets** menampilkan satu baris per surat, yang diawali "A signed letter covering" dan menyebutkan target-targetnya.
**Jika terjadi masalah:** lihat TS-11.
**Sumber:** `web/src/features/targets/SharedLetter.tsx`, `web/src/features/projects/ProjectDetailPage.tsx` (`TargetsPanel`), `api/app/routers/targets.py` (`upload_shared_letter`)

#### T-TGT-06 Menyetujui surat yang ditandatangani sebagai peninjau kedua

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:verify`). Hanya orang yang sudah masuk. Anda tidak boleh menjadi orang yang mengunggah surat tersebut atau yang mendaftarkan salah satu target yang dicakupnya.
**Sebelum memulai:** Ada surat yang ditandatangani dengan status **Awaiting review** (T-TGT-04 atau T-TGT-05).

1. Untuk satu target: buka halaman target. Untuk surat yang mencakup beberapa target: buka halaman proyek; baris surat tersebut berada di bagian atas panel **Targets**.
2. Pilih **View letter**.
3. Periksa bahwa surat tersebut ditandatangani dan menyebutkan target-target ini.
4. Pilih **Approve letter** (satu target) atau **Approve for all** (beberapa target).

**Hasil:** "Letter approved — ownership verified" (satu target) atau "Letter approved" beserta jumlah target yang terverifikasi muncul. Target-target tersebut berstatus **Verified**.

*Mengapa orang kedua.* Satu orang tidak boleh dapat sekaligus mengajukan dan menerima suatu otorisasi. Aturan empat mata (four-eyes) menjadikan setiap verifikasi berbasis surat sebagai keputusan dua orang.
**Jika terjadi masalah:** lihat TS-09.
**Sumber:** `web/src/features/targets/TargetVerificationPanel.tsx`, `web/src/features/targets/SharedLetter.tsx` (`PendingLetterRow`), `api/app/routers/targets.py` (`approve_letter`, `approve_shared_letter`, `_require_independent_reviewer`)

### 4.4 Menyimpan Rules of Engagement yang telah ditandatangani

*Rules of Engagement (RoE)* adalah perjanjian bertanda tangan dengan klien tentang ruang lingkup, jendela, dan tingkat kekritisan. Proyek tidak dapat diaktifkan tanpanya, dan gerbang menolak setiap target dari proyek yang tidak memilikinya.

#### T-TGT-07 Mengunggah RoE yang telah ditandatangani dan mencatat penanda tangannya

**Siapa yang dapat melakukan:** Admin, Lead (izin `projects:manage`).
**Sebelum memulai:** Anda memiliki RoE yang telah ditandatangani dalam bentuk berkas PDF, PNG, JPEG, atau teks biasa berukuran paling besar 15 MB. Proyek belum ditutup.

1. Buka halaman proyek.
2. Di kolom kanan, temukan panel **Rules of Engagement**. Selama belum ada dokumen yang tersimpan, panel menampilkan **required**.
3. Pilih **Upload document**.
4. Pilih berkasnya.
5. Tunggu "RoE uploaded". Panel menampilkan **on file**, nama berkas, ukurannya, dan bagian awal sidik jari SHA-256-nya.
6. Di **Signed by**, ketik nama dan jabatan penanda tangan.
7. Di **Signed on**, pilih tanggal penandatanganan.
8. Pilih **Save signer details**.

**Hasil:** "Signer details saved" muncul. Untuk mengganti dokumen di kemudian hari, pilih **Replace document**. Penggantian dokumen mencabut izin pengujian destruktif yang ada pada proyek: berikan izin itu lagi jika RoE yang baru mengotorisasinya (T-SCN-13).

> **Catatan:** Pada proyek yang aktif, Anda dapat mengoreksi penanda tangan dan tanggal, tetapi tidak dapat mengosongkannya.

**Jika terjadi masalah:** lihat TS-11 dan TS-12.
**Sumber:** `web/src/features/projects/ProjectDetailPage.tsx` (`RoePanel`), `api/app/routers/projects.py` (`upload_roe`, `update_project`), `api/app/documents.py`

#### T-TGT-08 Mengaktifkan proyek

**Siapa yang dapat melakukan:** Admin, Lead (izin `projects:manage`).
**Sebelum memulai:** RoE telah diunggah serta penanda tangan dan tanggalnya telah dicatat (T-TGT-07).

1. Buka halaman proyek.
2. Di bagian kepala, pilih **Activate**.
3. Di dialog **Activate project?**, periksa bahwa ketiga syarat telah dicentang: **Signed RoE uploaded**, **Signer recorded**, dan **Signing date recorded**.
4. Pilih **Activate**.

**Hasil:** "Project activated" muncul bersama "Targets can now be acted on once verified and in-window." Status berubah menjadi **Active**.
**Jika terjadi masalah:** lihat TS-12.
**Sumber:** `web/src/features/projects/ProjectDetailPage.tsx` (`ActivateButton`), `api/app/routers/projects.py` (`activate_project`)

### 4.5 Menjadikan target dapat dipindai

#### T-TGT-09 Menandai target terverifikasi sebagai siap

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:manage`).
**Sebelum memulai:** Target berstatus **Verified**.

1. Buka halaman target. Di panel **Verification**, di atas **History**, baris kesiapan bertuliskan "Verified — not yet ready".
2. Pilih **Mark ready**.

**Hasil:** "Target marked ready" muncul. Baris tersebut bertuliskan "Marked ready" dan "Inside an open window, scans are allowed."
**Sumber:** `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/targets.py` (`mark_ready`)

#### T-TGT-10 Memeriksa apakah target dapat dipindai

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer (izin `targets:read`).
**Sebelum memulai:** Target terdaftar dalam proyek yang dapat Anda lihat.

1. Pilih **Targets** di bilah sisi (atau tekan `g` lalu `t`).
2. Pilih **Actionable**, **Locked**, atau **Unverified** di atas tabel untuk memfilter. Kolom **Gate** menampilkan **actionable** atau **locked**; arahkan penunjuk ke **locked** untuk membaca alasannya.
3. Pilih baris target untuk membuka halamannya.
4. Baca panel **Gate** di bagian atas kolom kanan.

**Hasil:** Panel menampilkan **Actionable** dan "This target has cleared every gate. Scans are allowed.", atau **Locked** beserta daftar alasannya (§4.1). Kepala halaman menampilkan lencana yang sama. Jika target dapat ditindaklanjuti dan Anda dapat menjalankan pemindaian, kepala halaman juga menampilkan **Run scan**.
**Sumber:** `web/src/features/targets/TargetsPage.tsx`, `web/src/features/targets/TargetPage.tsx` (`GatePanel`)

### 4.6 Mencabut atau menghapus target

#### T-TGT-11 Mencabut verifikasi target

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:verify`).
**Sebelum memulai:** Target sudah terverifikasi dan ditandai siap; tombol **Revoke** hanya muncul pada kondisi itu.
**Kapan:** pemilik menarik persetujuannya, atau aset tersebut bukan lagi miliknya.

1. Buka halaman target. Di panel **Verification**, baris kesiapan bertuliskan "Marked ready".
2. Pilih **Revoke**.

**Hasil:** "Verification revoked" muncul bersama "Target returned to draft." Status berubah menjadi **Revoked** dan target terkunci. Pemindaian yang sedang berjalan pada target tersebut berhenti pada permintaan berikutnya. Untuk mengujinya lagi, buktikan kepemilikan kembali (§4.3).
**Sumber:** `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/targets.py` (`revoke_verification`)

#### T-TGT-12 Menghapus target

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:manage`).
**Sebelum memulai:** Proyek belum ditutup, dan tidak ada pemindaian yang sedang berjalan atau mengantre pada target tersebut.

> **Peringatan:** Penghapusan bersifat permanen dan menghapus target beserta pemindaian, temuan, spesifikasi, dan riwayat verifikasinya. Log audit menyimpan catatannya.

1. Buka halaman target.
2. Di bagian bawah kolom kanan, pada panel **Delete target**, pilih **Delete**.
3. Di dialog **Delete this target?**, baca apa saja yang akan dihapus.
4. Pilih **Delete target**.

**Hasil:** "Target deleted" muncul dan halaman proyek terbuka.
**Jika terjadi masalah:** lihat TS-07.
**Sumber:** `web/src/features/targets/DeleteTargetDialog.tsx`, `web/src/features/targets/TargetPage.tsx`, `api/app/routers/targets.py` (`delete_target`)

## 5. Pemindaian

### 5.1 Perjalanan pemindaian dari rencana hingga hasil

Pemindaian pada awalnya adalah sebuah *rencana*. Tidak ada yang dikirim ke target sampai seseorang menyetujui rencana tersebut.

```mermaid
flowchart LR
    P["Build plan"] -->|"gerbang terbuka"| AA["Awaiting approval"]
    P -->|"gerbang tertutup"| B["Blocked by gate"]
    AA -->|"Approve"| Q["Approved / Queued"]
    AA -->|"Reject"| RJ["Rejected"]
    Q --> RU["Running"]
    RU --> C["Completed (dapat sebagian)"]
    RU --> F["Failed"]
    Q -->|"Stop"| X["Cancelled"]
    RU -->|"Stop, atau otorisasi dicabut"| X
    Q -->|"Kill switch"| K["Killed"]
    RU -->|"Kill switch"| K
```

Rencana yang telah dibuat menunggu persetujuan (atau diblokir jika gerbang tertutup); pemindaian yang disetujui mengantre atau berjalan, lalu berakhir sebagai selesai (completed), gagal (failed), dibatalkan (cancelled), atau dihentikan paksa (killed), sedangkan rencana yang ditolak tidak pernah berjalan.

| Tahap | Siapa | Yang diperiksa |
|---|---|---|
| Rencana | pengguna dengan `scans:run` | kill switch, lisensi, gerbang, izin destruktif |
| Persetujuan | orang yang sudah masuk dengan `scans:run`, tidak pernah token API | hal yang sama sekali lagi, kebijakan persetujuan, dan apakah rencana masih menyatakan apa yang akan dijalankan |
| Mulai | dispatcher pemindaian RiftScope | kapasitas yang tersedia, satu pemindaian per target, kill switch, gerbang, lisensi, izin destruktif, umur persetujuan, dan apakah rencana masih menyatakan apa yang akan dijalankan |
| Berjalan | eksekutor pemindaian | gerbang setiap beberapa detik; setiap permintaan melewati aturan ruang lingkup di §5.2 |

Rencana membekukan apa yang akan dijalankan: pemeriksaan, laju permintaan, dan estimasi dibaca saat Anda membuatnya. Jika daftar probe, pengaturan atau kredensial target, atau fungsi pemindaian Focus berubah sebelum persetujuan, rencana ditolak pada saat persetujuan dengan pesan "This plan no longer says what would run", dan Anda membuatnya lagi.

**Sumber:** `docs/scan-flow.md` (sections 1 and 2), `api/app/routers/scans.py` (`plan_scan`, `approve_scan`), `api/app/scanning/plan_basis.py`, `api/app/scanning/dispatch.py` (`_start_refusal`, `_approval_too_old`)

### 5.2 Aturan keselamatan yang diikuti setiap pemindaian

Aturan berikut berlaku untuk setiap pemindaian, uji ulang, dan jadwal. Tidak satu pun dapat dinonaktifkan oleh pengguna.

- *Gerbang.* Target harus dapat ditindaklanjuti (§4.1) ketika rencana dibuat, ketika disetujui, ketika dimulai, dan sepanjang pemindaian berjalan.
- *Ruang lingkup.* Pemindaian hanya menjangkau host milik target itu sendiri: port target tersebut, ditambah port 80 dan 443 agar pemeriksaan transport dapat mencoba skema yang lain. Host lain mana pun ditolak, demikian pula alamat privat, loopback, link-local, dan alamat yang dicadangkan serta alamat metadata cloud, kecuali RoE proyek mengotorisasinya. Aturan yang sama ditegakkan di klien pemindaian yang digunakan pemeriksaan bawaan dan di proxy keluar (egress proxy) yang wajib dilalui mesin eksternal (Nuclei, ZAP), sehingga mesin yang berperilaku menyimpang pun tidak dapat keluar dari ruang lingkup. Setiap permintaan yang ditolak tercantum dalam log permintaan pemindaian beserta alasannya.
- *Non-destruktif secara bawaan.* Pemeriksaan bawaan hanya mengirim permintaan `GET`, `HEAD`, dan `OPTIONS`; satu-satunya pengecualian adalah permintaan login pada pemindaian terautentikasi, yang tetap melewati aturan ruang lingkup. Pengujian yang mengubah keadaan memerlukan dua otorisasi terpisah (§5.9).
- *Diatur lajunya dan dibatasi.* Setiap intensitas memiliki laju permintaan; target dapat memiliki batas atas yang lebih rendah (T-SCN-02); anggaran permintaan membatasi apa yang dikirim satu pemindaian. Pemindaian yang mencapai anggaran tersebut berhenti dan menyimpan apa yang telah ditemukannya.
- *Persetujuan manusia.* Setiap rencana pemindaian menunggu seseorang; jadwal hanya berjalan di bawah persetujuan tetap (standing approval) seseorang (§5.8); uji ulang mengulang satu pemeriksaan di balik suatu temuan dan bukan rencana baru (T-FND-08). Kebijakan persetujuan instalasi Anda, yang ditetapkan oleh Admin, menentukan siapa yang boleh menyetujui: **Anyone** (bawaan, termasuk orang yang merencanakannya), **Second person for destructive**, atau **Always a second person**. Anda dapat melihat kebijakan tersebut di bawah **Who may approve a plan** pada **Scan configuration** (T-SCN-15).
- *Satu per satu untuk setiap target.* Hanya satu pemindaian yang berjalan pada satu target dalam satu waktu, dan instalasi menjalankan jumlah yang terbatas secara bersamaan; pemindaian yang disetujui menunggu di antrean hingga ada slot kosong. Persetujuan berlaku untuk kurun waktu dekat: pemindaian yang belum dimulai dalam 24 jam sejak disetujui (nilai bawaan; administrator dapat mengubahnya) diblokir dan harus direncanakan serta disetujui kembali.
- *Kill switch* menghentikan semua pemindaian sekaligus (T-SCN-09).
- *Senyap bukan berarti hasil bersih.* Jika target tidak menjawab sama sekali, pemindaian berakhir sebagai Failed, tidak pernah sebagai "no findings". Pemeriksaan yang tidak dapat diselesaikan ditandai dalam cakupan (coverage) pemindaian, dan temuan sebelumnya dari pemeriksaan itu tidak dianggap sudah diperbaiki.

**Sumber:** `api/app/scanning/policy.py` (`scope_ports`, module docstring), `api/app/scanning/transport.py` (module docstring), `api/app/scanning/runner.py` (egress context), `api/app/scanning/settings.py` (`SecondApprover`, `ScanSettings`), `api/app/config.py` (`scan_approval_max_age_hours`), `web/src/features/system/ScanConfigurationPage.tsx` (`APPROVER_OPTIONS`), `docs/scan-flow.md`

### 5.3 Menyiapkan target untuk pemindaian

#### T-SCN-01 Memberikan login kepada pemindai untuk target yang terlindungi

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:manage`). **Test login** juga memerlukan `scans:run`.
**Sebelum memulai:** Edisi Anda mencakup pemindaian terautentikasi (Standard atau lebih tinggi). Untuk menggunakan **Test login**, target harus dapat ditindaklanjuti.

1. Buka halaman target.
2. Di kolom kanan, temukan panel **Login** (berlabel "Authenticated scanning").
3. Di **Method**, pilih **Request header**, **Session cookie**, **API key**, atau **Login with username & password**. (**None (anonymous)** memindai sebagai pengunjung yang tidak terautentikasi.)
4. Isi kolom-kolom yang diminta metode tersebut:
   - Request header: **Header name** (bawaan `Authorization`).
   - API key: **Parameter name** dan **Sent as** (**Request header** atau **Query parameter**).
   - Login with username & password: **Credentials sent as** (**Form fields (HTML form)** atau **JSON (API login)**), **Login URL**, **Username field**, **Password field**, **Username** dan, bila perlu, **Extra form fields** (bukan untuk rahasia: isinya disimpan tanpa enkripsi).
5. Ketik rahasianya (nilai header, nilai cookie, nilai API key, atau kata sandi). Jika rahasia sudah tersimpan, biarkan kolom kosong untuk mempertahankannya.
6. Disarankan: di **Logged-in check URL**, berikan halaman yang hanya berfungsi saat sudah login. Tanpanya, tidak ada yang menunjukkan bahwa kredensial diterima.
7. Di **Expected text on that page**, ketik teks yang hanya ditampilkan halaman tersebut saat sudah login (misalnya "Sign out").
8. Pilih **Save**.
9. Pilih **Test login**.

**Hasil:** "Authentication saved" muncul, lalu "Login succeeded" atau "Login failed" beserta alasannya. Rahasia dienkripsi saat disimpan, tidak pernah ditampilkan lagi, dan dijauhkan dari temuan serta log permintaan. Untuk kembali ke pemindaian anonim, pilih **Clear** ("Authentication cleared", "Scans run anonymously.").

> **Catatan:** Jika edisi Anda tidak mencakup pemindaian terautentikasi, pemindaian terhadap target yang memiliki kredensial ditolak sampai Anda memilih **Clear**.

**Sumber:** `web/src/features/targets/TargetAuthPanel.tsx`, `web/src/lib/labels.ts` (`TARGET_AUTH_KIND`), `api/app/routers/targets.py` (`set_target_auth`, `test_target_auth`, `clear_target_auth`), `api/app/target_auth.py`

#### T-SCN-02 Menetapkan batas pemindaian untuk satu target

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:manage`). Setiap orang dengan `targets:read` dapat membaca pengaturannya.
**Sebelum memulai:** Anda tahu jalur mana yang ingin dihindari pemilik dan laju permintaan yang dapat diterimanya (biasanya dari RoE).

1. Buka halaman target.
2. Di kolom kanan, temukan panel **This target** (berlabel "Scan settings").
3. Di **Excluded paths**, masukkan satu awalan jalur per baris yang tidak boleh pernah diminta pemindai (misalnya `/admin/`).
4. Di **Maximum requests per second**, masukkan batas atas antara 0.1 dan 50, atau biarkan kosong jika tanpa batas atas. Nilai ini membatasi laju setiap rencana untuk target ini, termasuk laju Nuclei.
5. Di **Extra request headers**, masukkan satu baris `Name: value` per header yang dikirim pada setiap permintaan (misalnya untuk mengidentifikasi lalu lintas Anda). Bukan untuk rahasia.
6. Hanya jika target menggunakan sertifikat yang ditandatangani sendiri atau sertifikat internal: aktifkan **Accept this target's certificate**.
7. Pilih **Save**.

**Hasil:** "Scan settings saved" muncul bersama "They apply to the next scan, retest and test login." Panel menampilkan **Customised**. Jika Anda menerima sertifikat tersebut, kepala halaman target menampilkan **Certificate not verified**; perubahan itu dicatat dalam log audit, dan pemeriksaan TLS tetap melaporkan apa yang salah pada sertifikat.
**Sumber:** `web/src/features/targets/TargetScanSettingsPanel.tsx`, `web/src/features/targets/TargetPage.tsx`, `api/app/routers/targets.py` (`set_target_scan_settings`)

### 5.4 Merencanakan pemindaian

#### T-SCN-03 Merencanakan pemindaian target

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`).
**Sebelum memulai:** Target dapat ditindaklanjuti (T-TGT-10) dan pemindaian tidak sedang dihentikan.

1. Buka halaman target.
2. Pilih **Run scan** di kanan atas kepala halaman. Dialog **Plan a scan** terbuka dengan host target di bawah judulnya.
3. Opsional: pilih **Preset** (T-SCN-04).
4. Di bawah **Profile**, pilih:
   - **Quick**: hanya melaporkan temuan High dan Critical;
   - **Full** (bawaan): melaporkan temuan pada setiap tingkat keparahan;
   - **Focus**: membatasi pemindaian pada fungsi API yang disetujui (§5.6).
5. Di bawah **Intensity**, pilih:
   - **Passive**: hanya membaca halaman dasar, dengan segelintir permintaan;
   - **Active** (bawaan): menambahkan probe galat dan refleksi;
   - **Thorough**: menambahkan enumerasi direktori, dengan laju yang lebih tinggi.
6. Opsional: buka **Checks and rate** dan centang pemeriksaan yang Anda inginkan. Pemeriksaan yang dicoret dinonaktifkan untuk setiap pemindaian di **Scan configuration**. **Back to the** … **preset** membatalkan pilihan Anda.
7. Opsional: di **Requests per second**, masukkan laju dari 0.1 sampai 50; biarkan kosong untuk menggunakan laju intensitas tersebut.
8. Opsional: aktifkan **Crawl the site first** untuk menjalankan pemeriksaan per halaman pada setiap halaman yang ditemukan di origin yang sama (hanya `GET`; tidak dengan Focus).
9. Opsional, jika terpasang dan berlisensi: aktifkan **Include Nuclei templates (CVE)**, **Include ZAP passive scan**, atau keduanya. Keduanya mengirim semua lalu lintas melalui proxy yang sama, yang menegakkan ruang lingkup.
10. Biarkan opsi destruktif nonaktif kecuali §5.9 berlaku.
11. Baca baris di atas tombol: "Non-destructive · read-only requests · scope-enforced · awaits your approval".
12. Pilih **Build plan**.

**Hasil:** Dialog berubah menjadi **Review plan**. Dialog menampilkan **Gate cleared** dan **awaiting approval**, profil, intensitas, **Est. requests**, **Rate**, pemeriksaan yang akan dijalankan, dan catatan (misalnya bahwa estimasi melampaui anggaran permintaan). Rencana disimpan dengan status **Awaiting approval**, meskipun Anda menutup dialog. Selanjutnya, setujui rencana atau serahkan kepada peninjau (T-SCN-05).

Untuk mengulang pemindaian yang telah berakhir (completed, failed, killed, atau cancelled), buka pemindaian itu dari halaman **Scans** dan pilih **Plan again**. Rencana baru memiliki profil, intensitas, pilihan Nuclei dan ZAP, serta ruang lingkup Focus yang sama, tetapi tidak membawa pemeriksaan kustom, laju, atau crawl Anda, dan tidak pernah membawa opt-in destruktif. Rencana itu menunggu persetujuan seperti rencana lainnya.
**Jika terjadi masalah:** jika gerbang menolak, formulir menampilkan "The gate refused this scan" beserta alasannya, dan rencana yang ditolak dicatat sebagai **Blocked by gate**; lihat TS-13.
**Sumber:** `web/src/features/scans/RunScanDialog.tsx`, `web/src/features/scans/ScanActions.tsx` (`PlanAgainButton`), `web/src/lib/labels.ts` (`SCAN_PROFILE`, `SCAN_INTENSITY`), `api/app/routers/scans.py` (`plan_scan`), `api/app/scanning/planner.py`

#### T-SCN-04 Memulai rencana dari preset

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`).
**Sebelum memulai:** Admin telah menetapkan preset di **Scan configuration** (RS-AM §5). Tanpa preset, kolom **Preset** tidak ditampilkan.

1. Di dialog **Plan a scan**, buka **Preset** (**Start from a preset…**).
2. Pilih preset. Preset yang menggunakan sesuatu yang tidak dimiliki edisi Anda diberi tanda, misalnya "Needs Professional".
3. Baca ringkasan di bawah kolom. Formulir di bawahnya terisi dari preset tersebut.
4. Ubah apa pun yang Anda perlukan, lalu lanjutkan dari langkah 4 T-SCN-03.

**Hasil:** Rencana dibuat dari profil, intensitas, pemeriksaan, laju, dan pilihan mesin preset tersebut, beserta perubahan Anda.
**Sumber:** `web/src/features/scans/PresetPicker.tsx`, `api/app/routers/scan_presets.py` (`list_presets`)

### 5.5 Menyetujui atau menolak rencana

Persetujuan menjadikan setiap pemindaian keputusan manusia yang diambil atas rencana yang persis: peninjau melihat pemeriksaan mana yang akan dijalankan, berapa banyak permintaan yang diperkirakan, dan dengan laju berapa, sebelum satu permintaan pun dikirim.

#### T-SCN-05 Menyetujui atau menolak rencana pemindaian

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`). Hanya orang yang sudah masuk. Di bawah kebijakan persetujuan orang kedua, Anda tidak dapat menyetujui rencana yang Anda ajukan sendiri.
**Sebelum memulai:** Ada rencana berstatus **Awaiting approval** (T-SCN-03), dan pemindaian tidak sedang dihentikan.

1. Temukan rencana tersebut di salah satu dari tiga tempat:
   - tepat setelah **Build plan**, di **Review plan**;
   - di halaman **Scans**, yang difilter ke **Needs approval** (baris **Overview** "… waiting for approval" membukanya), pada kolom **Action**;
   - di detail pemindaian (pilih barisnya di halaman **Scans**).
2. Baca rencananya: pemeriksaan, **Est. requests**, **Rate**, dan catatannya.
3. Di **Review plan**, Anda dapat mengetik **Decision note** jika perlu.
4. Pilih **Approve & run** (di **Review plan**) atau **Approve** (di daftar atau detail pemindaian). Untuk menolak rencana, pilih **Reject**.

**Hasil:** "Scan approved — running" muncul, atau "Scan approved — queued" beserta urutannya dalam antrean. Rencana yang ditolak menampilkan "Plan rejected" dan status **Rejected**. Jika kebijakan memerlukan orang kedua dan Anda yang mengajukan rencana, tombol bertuliskan **Needs a second approver** (atau **Leave for a second approver** di **Review plan**): mintalah peninjau lain. Anda tetap dapat menolaknya.
**Jika terjadi masalah:** lihat TS-14.
**Sumber:** `web/src/features/scans/RunScanDialog.tsx` (`PlanReview`), `web/src/features/scans/ScanActions.tsx`, `web/src/features/scans/queue.ts` (`approvedToast`), `api/app/routers/scans.py` (`approve_scan`, `reject_scan`)

### 5.6 Membatasi pemindaian Focus pada fungsi API yang disetujui

Pemindaian **Focus** hanya menguji fungsi API yang Anda setujui dari suatu spesifikasi (OpenAPI, Postman, Markdown, DOCX, atau PDF), dan temuannya dapat dilacak kembali ke fungsi dan bagian spesifikasi tersebut. Fungsi-fungsi yang disetujui membentuk *katalog fungsi* target.

#### T-SCN-06 Membangun dan menyetujui katalog fungsi

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`). Menyetujui katalog memerlukan orang yang sudah masuk.
**Sebelum memulai:** Edisi Anda mencakup pemindaian Focus dan katalog fungsi (Professional atau lebih tinggi). Anda memiliki spesifikasi API target (paling besar 15 MB).

1. Buka halaman target.
2. Di panel **Function catalog** (berlabel "Focus scans"), pilih **Build catalog** (atau **Manage catalog** jika katalog sudah ada). Dialog **Function catalog** terbuka.
3. Jika katalog sudah ada, pilih **New spec** untuk menambahkan spesifikasi lain.
4. Di bawah **Ingest method**, pilih **Paste text** (isi **File name** dan tempelkan **Specification**) atau **Upload file**.
5. Pilih **Build catalog** (teks yang ditempel) atau **Choose file** (unggahan). "Catalog built — N functions" muncul dan fungsi-fungsinya tercantum beserta peran dan sensitivitas datanya.
6. Centang fungsi yang akan disertakan. Fungsi yang tidak dicentang dikecualikan.
7. Pilih tombol persetujuan. Tombol tersebut bertuliskan "Approve <n> of <m>" (atau "Exclude all <m>" jika tidak ada yang dicentang).

**Hasil:** Fungsi yang disetujui menjadi ruang lingkup yang dapat digunakan pemindaian Focus. Ketika Anda memilih **Focus** di **Plan a scan**, fungsi-fungsi tersebut tercantum dan semuanya dicentang; hapus centang fungsi yang ingin Anda keluarkan dari pemindaian itu.
**Jika terjadi masalah:** lihat TS-15.
**Sumber:** `web/src/features/specs/SpecCatalogDialog.tsx`, `web/src/features/targets/TargetPage.tsx` (`CatalogPanel`), `api/app/routers/specs.py`, `web/src/features/scans/RunScanDialog.tsx`

### 5.7 Memantau, menghentikan, dan menghentikan paksa pemindaian

#### T-SCN-07 Memantau pemindaian dan membaca hasilnya

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer (izin `targets:read`). Strip pemantauan di halaman **Scans** memerlukan `scans:run`.
**Sebelum memulai:** Suatu pemindaian telah direncanakan (T-SCN-03).

1. Pilih **Scans** di bilah sisi (atau tekan `g` lalu `s`).
2. Pilih **In progress** untuk melihat rencana yang menunggu persetujuan serta pemindaian yang disetujui, mengantre, dan sedang berjalan.
3. Baca kolom **Status**: pemindaian yang mengantre menampilkan urutannya dalam antrean (misalnya *Queued · #2 in line*), sedangkan yang berjalan menampilkan tahap yang sedang dikerjakan.
4. Jika Anda dapat menjalankan pemindaian, baca strip pemantauan di atas daftar: worker (proses latar) pemindaian dan apakah worker tersebut melapor, **Running** (berapa banyak dari batasnya), **Queue**, 24 jam terakhir, dan peringatan apa pun dalam kata-kata.
5. Pilih baris pemindaian. Dialog **Scan detail** terbuka.
6. Baca dari atas ke bawah: **What changed** (**New**, **Reopened**, **No longer observed**), tahap-tahap pemindaian, **Findings**, **Coverage** (per pemeriksaan: permintaan, temuan, yang tersaring), **Requests** (setiap permintaan, diperbarui langsung selama berjalan; pilih tahap atau pemeriksaan untuk memfilter), dan **Plan** (apa yang disetujui).

**Hasil:** Anda tahu posisi pemindaian dan apa yang ditemukannya. Pemindaian yang berakhir lebih awal menyatakannya terlebih dahulu ("This scan was stopped", "The kill switch halted this scan", atau "This scan did not finish") dan menyimpan apa yang telah ditemukannya. "Partial results" berarti sebagian rencana tidak berjalan; pemeriksaan yang tidak selesai ditandai di **Coverage**, dan temuan sebelumnya dari pemeriksaan tersebut tidak dianggap sudah diperbaiki. Status dijelaskan di Lampiran B.
**Sumber:** `web/src/features/scans/ScansDashboardPage.tsx`, `web/src/features/scans/ScanMonitorPanel.tsx`, `web/src/features/scans/ScanDetailDialog.tsx`, `web/src/features/scans/ScanChangeSummary.tsx`, `web/src/features/scans/queue.ts`, `docs/scan-flow.md` (sections 5 and 6)

#### T-SCN-08 Menghentikan satu pemindaian

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`).
**Sebelum memulai:** Pemindaian telah disetujui, sedang mengantre, atau sedang berjalan.

1. Di halaman **Scans**, temukan pemindaian yang sedang berjalan atau mengantre (pilih **In progress**).
2. Pada kolom **Action**, pilih **Stop**. (Anda juga dapat memilih **Stop** di bagian atas detail pemindaian.)

**Hasil:** "Stopping — it ends at its next request" muncul untuk pemindaian yang sedang berjalan, atau "Removed from the queue — it never ran" untuk yang mengantre. Pemindaian berakhir sebagai **Cancelled** dan menyimpan apa yang telah ditemukannya. Pemindaian lain tetap berjalan.
**Sumber:** `web/src/features/scans/ScanActions.tsx`, `api/app/routers/scans.py` (`stop_scan`)

#### T-SCN-09 Menghentikan semua pemindaian dengan kill switch, dan melanjutkannya

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`). **Resume scanning** memerlukan orang yang sudah masuk.
**Sebelum memulai:** Tidak ada syarat lain: kill switch selalu tersedia bagi peran yang menjalankan pemindaian.
**Kapan:** klien meminta Anda berhenti sejenak, target berperilaku tidak semestinya, atau ada sesuatu yang tampak salah. Gunakan tanpa ragu: kill switch memang dirancang untuk ditarik.

1. Buka **Scans**.
2. Di kepala halaman, pilih **Kill switch** (kanan atas). Dialog **Halt all scanning?** terbuka.
3. Di **Reason**, sebutkan alasannya (misalnya "client asked us to pause").
4. Pilih **Halt everything**.

**Hasil:** "Scanning halted" muncul bersama "All traffic stopped." Setiap pemindaian yang sedang berjalan dihentikan pada permintaan berikutnya dan berakhir sebagai **Killed**; pemindaian yang mengantre diakhiri; rencana, persetujuan, dan uji ulang baru ditolak. Halaman **Scans** menampilkan "Scanning is halted" beserta alasan dan waktunya, dan **Overview** mencantumkannya paling atas di bawah **Needs attention**.

Untuk melanjutkan: di halaman **Scans**, pilih **Resume scanning**. "Scanning resumed" muncul. Pemindaian yang dihentikan paksa atau diakhiri tidak dimulai ulang; rencanakan kembali (T-SCN-03).
**Sumber:** `web/src/features/scans/KillSwitch.tsx`, `api/app/routers/system.py` (`engage_kill_switch`, `resume_scanning`), `api/app/scanning/killswitch.py`

#### T-SCN-10 Membandingkan dua pemindaian suatu target

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer (izin `targets:read`).
**Sebelum memulai:** Target memiliki sekurang-kurangnya dua pemindaian yang telah berjalan.

1. Buka halaman target.
2. Di panel **Scans**, centang dua pemindaian yang telah berjalan.
3. Pilih **Compare**.

**Hasil:** Dialog **Compare scans** menampilkan **Earlier scan** dan **Later scan** serta tiga kelompok: **Only in the later scan**, **Only in the earlier scan**, dan **In both**, masing-masing temuan beserta tingkat keparahan dan status terkininya. Pilih suatu temuan untuk membukanya.
**Sumber:** `web/src/features/scans/ScansPanel.tsx`, `web/src/features/scans/ScanCompareDialog.tsx`, `api/app/routers/scans.py` (`compare_scans`)

### 5.8 Menjalankan pemindaian sesuai jadwal

Jadwal mengulang pemindaian non-destruktif atas satu target. Jadwal hanya berjalan di bawah *persetujuan tetap* (standing approval) seseorang; mengubah apa atau kapan jadwal berjalan akan menghapus persetujuan tersebut.

#### T-SCN-11 Membuat jadwal

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`).
**Sebelum memulai:** Edisi Anda mencakup pemindaian terjadwal (Standard atau lebih tinggi).

1. Buka halaman target.
2. Di panel **Schedules** (berlabel "Recurring"), pilih **New schedule**. Dialog **New schedule** terbuka; semua waktu dalam UTC.
3. Di **Name**, ketik nama (misalnya "Weekly light").
4. Di bawah **How often**, pilih **Every N hours**, **Daily**, atau **Weekly**.
5. Atur kapan jadwal berjalan: **Hours between runs** untuk Every N hours; **Time (UTC)** untuk Daily; hari-hari dan **Time (UTC)** untuk Weekly.
6. Pilih **Profile** (**Quick** atau **Full**) dan **Intensity**.
7. Opsional: atur **Choose the checks**, **Requests per second**, **Include Nuclei templates**, **Include ZAP passive scan**, dan **Crawl the site first**.
8. Biarkan **Enabled** tetap aktif.
9. Pilih **Create schedule**.

**Hasil:** "Schedule created" muncul bersama "It will not run until it is approved." Jadwal tercantum dengan status **awaiting approval**.
**Sumber:** `web/src/features/targets/SchedulesPanel.tsx` (`ScheduleDialog`), `web/src/features/scans/ScanRecipeFields.tsx`, `api/app/routers/schedules.py` (`create_schedule`)

#### T-SCN-12 Menyetujui, menjalankan, menjeda, atau menghapus jadwal

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`). **Approve** dan **Run now** memerlukan orang yang sudah masuk. Di bawah kebijakan **Always a second person**, orang yang terakhir mengubah jadwal tidak dapat menyetujuinya.
**Sebelum memulai:** Jadwal sudah ada (T-SCN-11). **Approve**, **Run now**, **Edit**, dan **Enable** memerlukan pemindaian terjadwal dalam edisi Anda; **Pause** dan penghapusan selalu dapat dilakukan.

1. Buka halaman target dan temukan jadwal di panel **Schedules**.
2. Untuk memberikan persetujuan tetap, pilih **Approve**. "Schedule approved — it runs at its next time" muncul.
3. Untuk menjalankannya sekali sekarang, pilih **Run now**. "Run started — it goes through the queue" muncul.
4. Untuk mengubahnya, pilih **Edit**. Mengubah apa atau kapan jadwal berjalan menghapus persetujuan; mengganti nama atau menjeda tidak.
5. Untuk menghentikannya sementara, pilih **Pause**; pilih **Enable** untuk memulainya lagi.
6. Untuk menghapusnya, pilih tombol hapus.
7. Di dialog, konfirmasikan penghapusan. Pemindaian yang telah dibuat jadwal tersebut, beserta temuannya, tetap disimpan.

**Hasil:** Baris menampilkan keadaannya (**approved**, **awaiting approval**, **paused**, atau **disabled**), **Next run**, dan **Last result**. Suatu eksekusi jadwal dilewati selama kill switch aktif, ketika target tidak lolos gerbang, selama eksekusi sebelumnya masih aktif, atau ketika persetujuan tetap tidak lagi berlaku (misalnya rencana yang akan diperoleh eksekusi tersebut telah berubah sejak persetujuan diberikan, atau akan mengirim lebih dari dua kali lipat jumlah permintaan; persetujuan kemudian harus diberikan lagi); alasannya tampil di bawah **Last result**. Jadwal menonaktifkan dirinya sendiri ketika jendela proyek tertutup.
**Sumber:** `web/src/features/targets/SchedulesPanel.tsx`, `api/app/routers/schedules.py` (`approve_schedule`, `run_schedule_now`), `api/app/scanning/schedules.py`

### 5.9 Pengujian destruktif: opt-in terpisah

Pengujian yang mengubah keadaan (injeksi SQL aktif, brute force, injeksi perintah, penyalahgunaan unggah berkas) tidak pernah menjadi bagian dari pemindaian biasa. Pengujian ini memerlukan *dua kunci*: Lead atau Admin memberikan izin pengujian destruktif pada proyek, setelah RoE yang ditandatangani mengotorisasinya, dan setiap pemindaian ikut serta (opt-in) secara terpisah. Seorang peninjau kemudian menyetujui rencananya, dan ruang lingkup, jendela, serta kill switch tetap berlaku untuk setiap permintaan. Jadwal tidak pernah menjalankan pemeriksaan destruktif, dan **Plan again** tidak pernah membawa opt-in tersebut.

> **Catatan (tidak tersedia dalam versi ini):** Dalam build ini, kelas pengujian destruktif masih berupa placeholder. Pemindaian destruktif tidak mengirim apa pun untuk kelas-kelas tersebut, dan rencananya menyatakan bahwa kelas serangan yang diotorisasi "are not implemented in this build" (OI-04).

#### T-SCN-13 Mengotorisasi pengujian destruktif pada proyek

**Siapa yang dapat melakukan:** Admin, Lead (izin `projects:manage`). Hanya orang yang sudah masuk.
**Sebelum memulai:** RoE yang ditandatangani mengotorisasi pengujian destruktif secara tertulis, dan RoE tersebut tersimpan beserta penanda tangan dan tanggalnya (T-TGT-07). Edisi Anda mencakup pengujian destruktif (Standard atau lebih tinggi). Proyek belum ditutup.

1. Buka halaman proyek.
2. Di kolom kanan, temukan panel **Destructive testing**. Panel menampilkan **off**.
3. Aktifkan **Allow destructive scans**.

**Hasil:** "Destructive testing authorized" muncul dan panel menampilkan **enabled**. Untuk mencabut izin, nonaktifkan sakelarnya ("Destructive authorization revoked"); pencabutan tidak pernah memerlukan lisensi. Pemindaian yang sudah berjalan tetap memakai izin yang berlaku saat dimulai; rencana destruktif yang belum dimulai ditolak pada saat persetujuan atau saat akan dimulai.
**Jika terjadi masalah:** lihat TS-16.
**Sumber:** `web/src/features/projects/ProjectDetailPage.tsx` (`DestructiveAuthPanel`), `api/app/routers/projects.py` (`authorize_destructive`, `revoke_destructive`), `api/app/routers/scans.py` (`approve_scan`), `api/app/scanning/dispatch.py` (`_start_refusal`)

#### T-SCN-14 Menyertakan pemeriksaan destruktif dalam pemindaian

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`).
**Sebelum memulai:** Proyek memiliki izin destruktif (T-SCN-13).

1. Rencanakan pemindaian seperti pada T-SCN-03, langkah 1 sampai 9.
2. Di bagian **Destructive tests**, aktifkan **Include destructive checks**. Jika bagian tersebut menampilkan **not authorized**, proyek tidak memiliki izin.
3. Periksa baris di atas tombol: kini bertuliskan "Destructive · state-changing · scope-enforced · awaits your approval".
4. Pilih **Build plan**.

**Hasil:** **Review plan** menampilkan lencana merah **Destructive** beserta jumlah kelasnya, dan catatan rencana mencantumkannya. Rencana menunggu persetujuan (T-SCN-05); di bawah kebijakan **Second person for destructive**, orang lain selain Anda yang harus menyetujuinya.
**Sumber:** `web/src/features/scans/RunScanDialog.tsx` (`DestructiveOptIn`, `PlanReview`), `api/app/routers/scans.py` (`plan_scan`), `api/app/scanning/destructive.py`, `api/app/scanning/planner.py`

### 5.10 Melihat konfigurasi pemindaian

#### T-SCN-15 Membaca konfigurasi pemindaian

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`). Hanya Admin yang dapat mengubahnya (RS-AM §5).
**Sebelum memulai:** Tidak ada syarat lain: halaman ini hanya-baca bagi Anda kecuali Anda Admin.

1. Pilih **Scan configuration** di bilah sisi (atau tekan `g` lalu `n`).
2. Pilih tab: **Engine**, **Presets**, **Nuclei templates**, **Header rules**, **Probe lists**, **APK rules**, atau **History**.

**Hasil:** Anda melihat konfigurasi setiap pemindaian: di **Engine**, laju permintaan, anggaran, User-Agent, **Built-in checks** yang dinonaktifkan untuk setiap pemindaian, dan **Who may approve a plan**. Kecuali Anda Admin, halaman ini bertuliskan "You can see how scans are configured. Only an administrator can change it."
**Sumber:** `web/src/features/system/ScanConfigurationPage.tsx`, `api/app/routers/system.py` (`get_scan_settings`)

## 6. Temuan

### 6.1 Apa itu temuan dan bagaimana temuan bergerak

*Temuan* adalah satu kelemahan pada satu target. Temuan berasal dari pemeriksaan bawaan, mesin Nuclei dan ZAP, analisis aplikasi seluler, tinjauan kode AI yang telah disetujui seseorang, atau entri manual seorang tester. AI tidak pernah membuat temuan dengan sendirinya. Ketika pemindaian berikutnya melihat kelemahan yang sama lagi, RiftScope memperbarui temuan yang sudah ada ("N× · last …" di bawah **Observed**) alih-alih menambahkan temuan baru.

Setiap temuan memuat:

- *tingkat keparahan* (Critical, High, Medium, Low, Info) dari vektor CVSS 4.0. Mesin mengusulkan vektornya (**engine proposed**); seseorang mengonfirmasi atau mengoreksinya (**human-confirmed**);
- *prioritas* dari **P1** (mendesak, perbaiki sekarang) sampai **P4** (backlog), yang diusulkan dari tingkat keparahan, tingkat keyakinan, dan sensitivitas data;
- *status* dalam siklus hidup remediasi;
- penanda ketika eksekusi pemindaian terakhir tidak melaporkannya: **earlier scan** atau **earlier build** (eksekusi terakhir sudah mencari dan tidak melihatnya), atau **not re-checked** (eksekusi terakhir tidak mencarinya, sehingga temuan itu tidak dianggap sudah diperbaiki).

```mermaid
flowchart LR
    O["Open"] -->|"Confirm"| CF["Confirmed"]
    CF -->|"Mark assigned"| AS["Assigned"]
    AS -->|"Start fixing"| IP["In progress"]
    IP -->|"Claim fix"| FC["Fix claimed"]
    FC -->|"Retest / Send to manual retest"| RT["Retesting"]
    RT -->|"tidak tereproduksi / Close · verified"| CL["Closed"]
    RT -->|"masih ada / Reopen"| RO["Reopened"]
    RO -->|"Mark assigned"| AS
    RO -->|"Start fixing"| IP
    CL -->|"terlihat lagi / Reopen"| RO
    O -->|"Reject · false positive"| FP["False positive"]
    O -->|"Accept risk…"| RA["Risk accepted"]
```

Temuan dikonfirmasi, ditugaskan, diperbaiki, dan diuji ulang hingga ditutup atau dibuka kembali; pada tahap-tahap awal, temuan dapat ditolak sebagai positif palsu (false positive) atau risikonya diterima.

Seluruh langkah yang diizinkan tercantum di Lampiran B. Status positif palsu dapat dicapai dari Open, Confirmed, Assigned, dan Reopened; penerimaan risiko dari Open, Confirmed, Assigned, In progress, dan Reopened. Keduanya dapat dibatalkan kembali ke Open. Mengubah status, prioritas, atau penanggung jawab memerlukan `findings:triage` (Admin, Lead, Developer). Uji ulang memerlukan `scans:run` (Admin, Lead, Tester).

**Sumber:** `api/app/triage.py` (`ALLOWED_TRANSITIONS`, `propose_priority`), `api/app/enums.py` (`FindingStatus`, `LatestRun`), `web/src/features/findings/FindingDetailDialog.tsx` (`ACTION_LABEL`), `web/src/features/findings/FindingsTable.tsx`, `web/src/features/findings/FindingsPage.tsx`

### 6.2 Menemukan temuan yang Anda perlukan

#### T-FND-01 Menemukan, memfilter, dan mengekspor temuan

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer, Client viewer (izin `findings:read`).
**Sebelum memulai:** Proyek yang dapat Anda lihat memiliki temuan (dari pemindaian, analisis aplikasi, atau entri manual).

1. Pilih **Findings** di bilah sisi (atau tekan `g` lalu `f`). Halaman **Findings & remediation** terbuka.
2. Ketik di **Search title, CWE, CVE, endpoint, target**.
3. Pilih tingkat keparahan di atas tabel (**All** atau satu tingkat keparahan; masing-masing menampilkan jumlahnya).
4. Di daftar status, pilih **Any status**, **Needs work** (setiap status yang masih memerlukan pekerjaan), atau satu status.
5. Di daftar prioritas, pilih **Any priority** atau **P1** sampai **P4**.
6. Pilih judul kolom untuk mengurutkan berdasarkan kolom itu; pilih lagi untuk membalik urutannya.
7. Pilih baris temuan. Detailnya terbuka di atas daftar.
8. Untuk membawa daftar yang sudah difilter, pilih **Export CSV** di kepala halaman.

**Hasil:** Anda melihat temuan yang cocok, dan alamat menyimpan filter Anda (T-GS-07). Ekspor menampilkan "Exported N findings". Di halaman target, panel **Findings** menampilkan hal yang sama untuk satu target; pilih **All history** untuk menyertakan temuan yang tidak dilaporkan oleh eksekusi pemindaian terakhir.
**Sumber:** `web/src/features/findings/FindingsPage.tsx`, `web/src/features/findings/FindingsPanel.tsx`, `web/src/features/findings/FindingsTable.tsx`, `api/app/routers/findings.py` (`list_all_findings`)

### 6.3 Menilai dan menugaskan temuan

#### T-FND-02 Mengonfirmasi atau mengoreksi tingkat keparahan temuan

**Siapa yang dapat melakukan:** Admin, Lead, Developer (izin `findings:triage`).
**Sebelum memulai:** Temuan sedang terbuka di hadapan Anda (T-FND-01).

1. Buka temuan (T-FND-01).
2. Di kartu **CVSS 4.0 severity**, baca tingkat keparahan dan vektornya. **engine proposed** berarti belum ada yang mengonfirmasinya.
3. Jika vektor yang diusulkan sudah benar, pilih **Confirm proposed** dan berhenti di sini.
4. Jika tidak, pilih **Edit vector**.
5. Ubah metriknya.
6. Pilih **Confirm severity**.

**Hasil:** "Severity confirmed" muncul dan kartu menampilkan **human-confirmed**. Tingkat keparahan mengikuti vektor yang dikonfirmasi.
**Sumber:** `web/src/features/findings/FindingDetailDialog.tsx` (`SeverityCard`), `web/src/features/findings/Cvss4Builder.tsx`, `api/app/routers/findings.py` (`confirm_severity`)

#### T-FND-03 Mengatur prioritas dan penanggung jawab temuan

**Siapa yang dapat melakukan:** Admin, Lead, Developer (izin `findings:triage`).
**Sebelum memulai:** Orang yang Anda tugaskan memiliki akun staf yang aktif.

1. Buka temuan.
2. Di **Priority**, pilih **P1** sampai **P4** (masing-masing beserta artinya, misalnya "Urgent — fix now").
3. Di **Assignee**, pilih anggota tim, atau **Unassigned**. Client viewer tidak pernah ditawarkan.

**Hasil:** Perubahan langsung tersimpan. Penanggung jawab tampil di daftar dan, bagi client viewer, sebagai nama tanpa detail kontak.
**Sumber:** `web/src/features/findings/FindingDetailDialog.tsx` (`RatingsRow`), `api/app/routers/findings.py` (`update_finding`, `list_assignees`), `api/app/serializers.py` (`finding_out`)

### 6.4 Menuntaskan temuan hingga ditutup

#### T-FND-04 Membawa temuan melalui remediasi

**Siapa yang dapat melakukan:** Admin, Lead, Developer (izin `findings:triage`).
**Sebelum memulai:** Temuan berada pada status yang mengizinkan langkah tersebut (Lampiran B).

1. Buka temuan. Kartu **Lifecycle** menampilkan status saat ini dan satu tombol untuk setiap langkah berikutnya yang diizinkan.
2. Pilih **Confirm** jika temuan tersebut nyata.
3. Atur penanggung jawab (T-FND-03), lalu pilih **Mark assigned**.
4. Ketika pekerjaan dimulai, pilih **Start fixing**.
5. Di **Fix note**, tuliskan apa yang diubah untuk memperbaikinya.
6. Pilih **Claim fix**.

**Hasil:** Status menjadi **Fix claimed**. Jika pemindai dapat menguji ulang temuan tersebut, seseorang yang dapat menjalankan pemindaian mengujinya ulang (T-FND-08); bagi pengguna yang tidak dapat menjalankan pemindaian, kartu bertuliskan "Fix claimed — someone who can run scans retests it to close or reopen." **Overview** mencantumkan perbaikan yang diklaim untuk para tester. Temuan tanpa pemeriksaan otomatis diverifikasi secara manual: pilih **Send to manual retest**, lalu **Close · verified** atau **Reopen**.
**Jika terjadi masalah:** lihat TS-17.
**Sumber:** `web/src/features/findings/FindingDetailDialog.tsx` (`LifecycleCard`), `api/app/routers/findings.py` (`update_finding`), `api/app/triage.py`

#### T-FND-05 Menolak positif palsu, dan mengingatnya

**Siapa yang dapat melakukan:** Admin, Lead, Developer (izin `findings:triage`).
**Sebelum memulai:** Temuan berstatus Open, Confirmed, Assigned, atau Reopened, dan Anda dapat menjelaskan mengapa temuan itu positif palsu.

1. Buka temuan.
2. Untuk menolak temuan ini saja, pilih **Reject · false positive** di kartu **Lifecycle**. Untuk sekaligus mengajari RiftScope, lanjutkan dengan kartu **False-positive memory** sebagai gantinya.
3. Centang **Also apply to matching findings**.
4. Di bawah **How far the rule reaches**, pilih **This target**, **This project**, atau **Whole organization**.
5. Di **Reason (required)**, jelaskan mengapa temuan ini positif palsu di lingkup tersebut.
6. Opsional: atur **Rule expires (optional)**.
7. Pilih **Reject and remember**.

**Hasil:** "Marked false positive and remembered" muncul. Temuan terbuka yang cocok dalam lingkup tersebut (pemeriksaan, CWE, parameter, dan judul yang sama) langsung menjadi **False positive**, dan temuan baru yang cocok dibuat dengan status itu. Aturan tidak pernah menandai temuan High atau Critical dengan sendirinya: kecocokan seperti itu tetap terbuka dengan sebuah catatan. Setiap temuan yang ditandai suatu aturan mendapat entri audit tersendiri.
**Sumber:** `web/src/features/findings/FalsePositiveMemory.tsx`, `api/app/routers/suppressions.py` (`mark_false_positive_and_remember`), `api/app/suppressions.py`

#### T-FND-06 Meninjau dan mengubah aturan positif palsu

**Siapa yang dapat melakukan:** Admin, Lead, Developer (izin `findings:triage`).
**Sebelum memulai:** Sekurang-kurangnya ada satu aturan (T-FND-05).

1. Pilih **False-positive rules** di bilah sisi (atau tekan `g` lalu `x`).
2. Baca setiap aturan: **Matches**, **Applies to**, **Reason**, **Holding** (berapa banyak temuan yang ditahannya sebagai positif palsu), **Expires**, dan **Enabled**.
3. Ubah tanggal kedaluwarsa, nonaktifkan atau aktifkan aturan, atau hapus aturan dengan tombol di ujung barisnya.

**Hasil:** "Rule enabled" atau "Rule disabled", "Expiry saved" atau "Expiry removed", atau "Rule deleted" muncul. Menonaktifkan atau menghapus aturan menghentikan pencocokannya; temuan yang sudah ditandainya tetap seperti semula. Ketika tanggal kedaluwarsa aturan terlewati, temuan yang ditandainya kembali ke **Open**, kecuali seseorang telah menjadikan putusan itu sebagai keputusannya sendiri.
**Sumber:** `web/src/features/findings/SuppressionRulesPage.tsx`, `api/app/routers/suppressions.py`, `api/app/suppressions.py`

#### T-FND-07 Menerima risiko hingga suatu tanggal

**Siapa yang dapat melakukan:** Admin, Lead, Developer (izin `findings:triage`). Hanya orang yang sudah masuk.
**Sebelum memulai:** Temuan berstatus Open, Confirmed, Assigned, In progress, atau Reopened, dan klien menerima risikonya.

1. Buka temuan.
2. Di kartu **Lifecycle**, pilih **Accept risk…**.
3. Di **Expires**, pilih hari terakhir berlakunya penerimaan (tanggal di masa depan).
4. Di **Reason**, jelaskan kontrol pengganti (compensating control).
5. Pilih **Accept risk**. Anda tercatat sebagai pemberi persetujuan.

**Hasil:** "Risk accepted" muncul; status menjadi **Risk accepted** hingga tanggal yang ditampilkan. Tujuh hari sebelum kedaluwarsa, kanal notifikasi yang berlangganan diberi tahu; setelah tanggal tersebut terlewati, temuan kembali ke **Open** secara otomatis. (Developer dapat menerima risiko karena perannya memiliki `findings:triage`; hal ini dicatat untuk dikonfirmasi sebagai OI-08.)
**Jika terjadi masalah:** lihat TS-17.
**Sumber:** `web/src/features/findings/FindingDetailDialog.tsx` (`LifecycleCard`), `api/app/routers/findings.py` (`risk_accept`), `api/app/risk_acceptance.py`

#### T-FND-08 Menguji ulang perbaikan

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`).
**Sebelum memulai:** Temuan berasal dari pemeriksaan bawaan (temuan manual dan temuan mesin diverifikasi secara manual, T-FND-04) dan berstatus Confirmed, Assigned, In progress, Fix claimed, atau Reopened. Target dapat ditindaklanjuti, pemindaian tidak sedang dihentikan, dan tidak ada pemindaian yang sedang berjalan pada target tersebut.

1. Buka temuan (misalnya dari baris **Overview** tentang perbaikan yang diklaim).
2. Di kartu **Lifecycle**, pilih **Retest**.

**Hasil:** "Retest started" muncul bersama "Re-running only this check." Status menjadi **Retesting** sampai pemeriksaan selesai dijalankan; kemudian temuan menjadi **Closed** (tidak tereproduksi) atau **Reopened** (masih ada), dan kartu menampilkan tanggal uji ulang terakhir. Jika target tidak memungkinkan pemeriksaan melihat (misalnya target menjawab 401, 403, 404, 429, atau galat server), uji ulang tidak meyakinkan (inconclusive): temuan kembali ke status sebelumnya, dengan alasannya dicatat. Uji ulang tidak memerlukan persetujuan rencana karena hanya mengulang satu pemeriksaan di balik temuan tersebut, di bawah gerbang dan kill switch yang sama dengan pemindaian.
**Jika terjadi masalah:** lihat TS-18.
**Sumber:** `web/src/features/findings/FindingDetailDialog.tsx` (`LifecycleCard`), `api/app/routers/findings.py` (`retest_finding_endpoint`), `api/app/scanning/retest.py`

### 6.5 Mencatat hal yang tidak dapat ditemukan pemindai

#### T-FND-09 Mencatat temuan manual

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `findings:write`).
**Sebelum memulai:** Target terdaftar dalam proyek yang dapat Anda lihat, dan Anda telah mengonfirmasi kelemahan tersebut secara manual.

1. Buka **Findings**.
2. Di kepala halaman, pilih **New finding**.
3. Di dialog **New finding**, pilih **Target**.
4. Isi **Title** dan **Description** (apa yang salah dan bagaimana Anda mengonfirmasinya).
5. Pilih **Severity** dan **Confidence**.
6. Opsional: isi **CWE**, **CVE**, dan **Endpoint**.
7. Pilih **Add finding**.

**Hasil:** "Finding recorded" muncul bersama "Manually entered — triage it like any other." Temuan berstatus **Open** dan ditandai **manual**; vektor CVSS 4.0 diusulkan dari tingkat keparahan agar dikonfirmasi oleh pelaku triase.
**Sumber:** `web/src/features/findings/ManualFindingDialog.tsx`, `api/app/routers/findings.py` (`create_manual_finding`)

### 6.6 Bekerja dengan pelacak isu

#### T-FND-10 Menghubungkan proyek ke Jira atau GitHub Issues

**Siapa yang dapat melakukan:** Admin, Lead (izin `projects:manage`).
**Sebelum memulai:** Edisi Anda mencakup sinkronisasi pelacak isu (Professional atau lebih tinggi). Anda memiliki token API untuk pelacak tersebut.

1. Buka halaman proyek.
2. Di kolom kanan, temukan panel **Issue tracker** dan pilih **Connect a tracker**.
3. Di bawah **Tracker**, pilih **Jira** atau **GitHub Issues**.
4. Untuk Jira, isi **Jira base URL** (hanya https), **Project key**, **Issue type**, dan **Account email** (biarkan kosong untuk personal access token Data Center). Untuk GitHub, isi **Repository** dalam bentuk owner/name.
5. Tempelkan **API token**. Token disimpan terenkripsi dan tidak pernah ditampilkan lagi.
6. Pilih **Connect**.

**Hasil:** "Connected to <tracker>" muncul. Panel menampilkan koneksi tersebut dan **Linked findings**. Isu yang tertaut diperiksa setiap jam. **Edit** mengubah koneksi; **Disconnect** menghapus token dan mempertahankan tautan isu yang ada, yang setelah itu tidak lagi disinkronkan.
**Sumber:** `web/src/features/projects/TrackerPanel.tsx`, `api/app/routers/trackers.py` (`put_tracker`, `delete_tracker`)

#### T-FND-11 Mengajukan temuan sebagai isu dan memantau statusnya

**Siapa yang dapat melakukan:** Admin, Lead, Developer (izin `findings:triage`).
**Sebelum memulai:** Proyek terhubung ke pelacak (T-FND-10).

1. Buka temuan. Temukan kartu **Issue tracker**.
2. Opsional: centang **Include evidence**. Opsi ini nonaktif secara bawaan; isu mendapat judul, tingkat keparahan, deskripsi, ringkasan remediasi, dan tautan balik.
3. Pilih tombol buat. Labelnya menyebutkan pelacaknya ("Create <tracker> issue").
4. Kemudian, pilih **Sync** untuk membaca status isu, atau pilih **Sync now** di panel **Issue tracker** proyek untuk setiap temuan yang tertaut.

**Hasil:** "Issue <key> created" muncul dan kartu menautkan ke isu tersebut. Ketika isu ditutup di pelacak, temuan yang sedang dalam remediasi berpindah ke **Fix claimed**; uji ulang di sini tetap yang menutup temuan tersebut.
**Sumber:** `web/src/features/findings/IssueTrackerCard.tsx`, `web/src/features/projects/TrackerPanel.tsx`, `api/app/routers/trackers.py` (`create_finding_issue`, `sync_finding_issue`, `sync_project_issues`)

### 6.7 Menggunakan panduan remediasi

#### T-FND-12 Membaca dan membagikan remediasi suatu temuan

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer, Client viewer (izin `findings:read`). Mencatat tumpukan teknologi (technology stack) target memerlukan `targets:manage`.
**Sebelum memulai:** Temuan sedang terbuka di hadapan Anda (T-FND-01).

1. Buka temuan dan gulir ke bagian remediasi.
2. Baca **Do now**, **Permanent fix**, contohnya, dan **Verify the fix** (perintah yang perlu dijalankan dan hasil yang diharapkan).
3. Jika contohnya bergantung pada teknologi, pilih tumpukannya: **Target stack** menyimpannya untuk temuan dan laporan target tersebut (memerlukan `targets:manage`); **Show for** hanya mengubah tampilan Anda.
4. Pilih **Copy as ticket** untuk menyalin temuan, perbaikan, dan cara memverifikasinya dalam format Markdown.

**Hasil:** "Copied as a ticket" muncul; tempelkan di tempat tim Anda melacak pekerjaan.
**Sumber:** `web/src/features/findings/RemediationCard.tsx`, `api/app/routers/findings.py` (`finding_remediation`)

## 7. Analisis aplikasi seluler (APK)

### 7.1 Apa yang dilakukan analisis aplikasi seluler

Aplikasi Android adalah target tersendiri, bertipe **Mobile app**, yang dinamai menurut paketnya. Anda menambahkannya dengan mengunggah APK-nya, dan setiap build yang Anda unggah dianalisis di dalam RiftScope: build tersebut tidak pernah dipasang atau dijalankan. Tidak ada yang dikirim melalui jaringan untuknya, sehingga aplikasi ini tidak memiliki pemeriksaan kepemilikan, gerbang, pemindaian, maupun jadwal; backend aplikasi diuji sebagai target web dan API proyek.

Pemeriksaan bawaannya adalah **Manifest**, **Network**, **Signing**, **Secrets**, **Code**, dan **Components** (pustaka dengan CVE yang diketahui). Jika administrator telah menyiapkannya, analisis mendalam menyusul di latar belakang: **MobSF**, **Decompile**, dan **AI code review**. Apa yang ditemukan pemeriksaan dicatat bersama temuan target seperti temuan mesin lainnya. Ukuran APK secara bawaan paling besar 200 MB; administrator dapat mengubah batas tersebut (RS-AM §5).

**Sebelum memulai (semua tugas dalam bab ini):** edisi Anda mencakup analisis aplikasi seluler (Enterprise, atau add-on Mobile untuk Standard dan Professional).

**Sumber:** `web/src/features/targets/TargetPage.tsx` (`AppPanel`), `web/src/lib/labels.ts` (`APK_CHECK`, `APK_STAGE`), `api/app/enums.py` (`TargetType`), `api/app/config.py` (`apk_max_mb`), `api/app/routers/apk.py`

### 7.2 Menganalisis aplikasi dan memanfaatkan apa yang disebutkannya

#### T-APK-01 Menambahkan aplikasi seluler ke proyek

**Siapa yang dapat melakukan:** Admin, Lead (izin `targets:manage` dan `scans:run`).
**Sebelum memulai:** Proyek belum ditutup.

1. Buka halaman proyek.
2. Di panel **Targets**, pilih **Add targets**.
3. Di **Type**, pilih **Mobile app**.
4. Di **APK file**, pilih **Choose file**.
5. Pilih berkas APK.
6. Pilih **Add mobile app**. Dialog menampilkan proses unggah, lalu "Analysing — a large app can take a minute."

**Hasil:** Target aplikasi dibuat, dinamai menurut paketnya, dan halamannya terbuka dengan build tersebut tercantum di panel **Builds**; pesan "Analysed <app>" menyebutkan jumlah temuannya. Jika proyek sudah memiliki aplikasi ini, unggahan dianalisis sebagai build berikutnya.
**Jika terjadi masalah:** lihat TS-20.
**Sumber:** `web/src/features/targets/AddTargetsDialog.tsx`, `web/src/features/apk/ApkFileField.tsx`, `web/src/features/apk/analysed.ts` (`apkAnalysed`), `api/app/routers/apk.py` (`add_mobile_app`)

#### T-APK-02 Menganalisis build baru suatu aplikasi

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`).
**Sebelum memulai:** Target aplikasi sudah ada (T-APK-01) dan proyeknya belum ditutup.

1. Buka halaman target aplikasi.
2. Di panel **Builds** (berlabel "Static analysis"), pilih **Analyse a build**.
3. Pilih berkas APK.

**Hasil:** Unggahan dan analisis berjalan, lalu analisis build tersebut terbuka dan build tercantum beserta temuan dan level SDK-nya. Selama analisis mendalam berjalan, build menampilkan lencana dan halaman terus mengikutinya.
**Jika terjadi masalah:** lihat TS-20.
**Sumber:** `web/src/features/apk/ApkBuildsPanel.tsx`, `api/app/routers/apk.py` (`upload_apk`)

#### T-APK-03 Membaca analisis aplikasi

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer (izin `targets:read`).
**Sebelum memulai:** Sekurang-kurangnya satu build aplikasi telah dianalisis.

1. Buka halaman target aplikasi.
2. Di panel **Builds**, pilih baris build.
3. Baca fakta di bagian atas: **File**, **SHA-256**, **Android versions**, **Manifest flags**, **Signature**, **Signed by**, dan **Analysed**.
4. Baca **Checks**: setiap pemeriksaan beserta apa yang ditemukannya; **not checked** atau **chosen code** berarti pemeriksaan tersebut tidak melihat semuanya.
5. Baca **Findings of this build**, lalu **Deep analysis** (setiap tahap menampilkan **waiting**, **done**, **failed**, **not run**, atau **not set up**).
6. Buka lipatan **Exported components**, **Libraries identified**, **Permissions requested**, dan **Hosts named in the app**, lalu baca **Endpoints the app names**.

**Hasil:** Anda tahu build apa ini dan apa yang diekspos olehnya. "Some checks could not look at everything." di bagian atas berarti hasilnya tidak lengkap; temuan sebelumnya tidak dianggap sudah diperbaiki.
**Sumber:** `web/src/features/apk/ApkAnalysisDialog.tsx`, `web/src/features/apk/ApkDeepAnalysis.tsx`

#### T-APK-04 Meminta tinjauan AI atas kode suatu build

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer (izin `ai:propose`).
**Sebelum memulai:** Di **Deep analysis** build tersebut, tahap **Decompile** berstatus **done** dan tahap **AI code review** menampilkan **not run** atau **failed**. (Jika tinjauan sudah berjalan dengan sendirinya, barisnya menautkan ke usulan sebagai gantinya.)

1. Buka analisis build tersebut.
2. Pada baris **AI code review** di **Deep analysis**, pilih **Request the review**.

**Hasil:** "Review requested" muncul bersama "What it proposes waits for approval in the AI Console." Pilih **Review the proposal in the AI Console** untuk memantaunya. Tidak ada yang menjadi temuan sampai Lead atau Admin menyetujui usulan tersebut (T-AI-04). Model yang di-hosting pihak lain tidak pernah dikirimi kode aplikasi kecuali seseorang memintanya dengan cara ini.
**Sumber:** `web/src/features/apk/ApkDeepAnalysis.tsx` (`RequestReview`), `api/app/ai/agents/apk_review.py`

#### T-APK-05 Mengirim jalur yang disebutkan aplikasi ke katalog target

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `scans:run`).
**Sebelum memulai:** Edisi Anda mencakup pemindaian Focus dan katalog fungsi (Professional atau lebih tinggi). Host tempat jalur-jalur tersebut berada adalah target web atau API proyek ini.

1. Buka analisis build tersebut dan temukan **Endpoints the app names**.
2. Untuk host yang ditandai **target of this project**, pilih **Send to its catalog**. Untuk **API client paths**, yang tidak menyebutkan host, pilih target di **Send to a target's catalog…**.

**Hasil:** Sebuah pesan menyebutkan berapa banyak jalur yang dikirim ke katalog target. Jalur-jalur tersebut menunggu persetujuan di katalog fungsi target itu (T-SCN-06); jalur yang disetujui menjadi ruang lingkup pemindaian Focus.
**Sumber:** `web/src/features/apk/ApkDeepAnalysis.tsx`, `api/app/routers/apk.py` (`import_apk_endpoints`)

## 8. Bantuan AI

### 8.1 Apa yang dapat dan tidak dapat dilakukan AI

Agen AI RiftScope *hanya mengusulkan*. Setiap saran menunggu di **AI Console** sampai seseorang menyetujui atau menolaknya; baru setelah itu kode deterministik milik RiftScope sendiri menerapkannya. AI:

- tidak pernah mengirim lalu lintas ke target, merencanakan pemindaian yang berjalan dengan sendirinya, atau menyetujui apa pun;
- tidak pernah membuat temuan dengan sendirinya;
- menerima konten target sebagai data, tidak pernah sebagai instruksi, dan bukti disamarkan (rahasia, kredensial, dan, jika diaktifkan, data pribadi ditutupi) sebelum model mana pun melihatnya.

| Agen | Mengusulkan untuk | Akibat menyetujui |
|---|---|---|
| Planner | sebuah target | Membuat rencana pemindaian, yang tetap menunggu persetujuannya sendiri (T-SCN-05) |
| Triage | sebuah temuan | Menuliskan penilaian CVSS 4.0, tingkat keyakinan, dan prioritas, atau menandai temuan sebagai positif palsu |
| Remediation | sebuah temuan | Menuliskan panduan ke dalam catatan perbaikan temuan |
| Reporter | sebuah proyek | Tidak ada yang berubah: draf ringkasan eksekutif bersifat saran |
| Spec | sebuah dokumen spesifikasi | Menerapkan keputusan setujui atau kecualikan serta sensitivitas data ke katalog fungsi, tidak pernah menimpa keputusan seseorang |
| APK code review | sebuah analisis aplikasi | Mencatat temuan yang diusulkan |
| Compliance | sebuah temuan | Memetakan temuan ke kontrol PCI DSS, ISO 27001, dan OWASP ASVS / MASVS yang terkait dengannya |

*Mengapa AI hanya mengusulkan.* Model bisa keliru, dan teks pada target dapat mencoba memanipulasinya. Dengan menempatkan seseorang di antara setiap usulan dan setiap perubahan, serta menjauhkan AI dari lalu lintas, saran yang buruk paling jauh hanya akan ditolak.

Dialog **Propose with AI** (T-AI-01) menawarkan agen yang mengusulkan untuk sebuah temuan, target, atau proyek. Tinjauan kode APK diminta dari analisis build tersebut (T-APK-04); agen Spec tidak memiliki kontrol di aplikasi web (OI-11).

Model mana yang menjawab (pengusul bawaan, model yang di-hosting sendiri, atau model yang di-hosting pihak lain) ditetapkan oleh administrator (RS-AM §5). Tanpa usulan berbasis model dalam edisi Anda (Professional atau lebih tinggi), konsol bertuliskan "Model-backed proposals are not part of this edition: the built-in proposer answers instead." Untuk menyetujui usulan, Anda memerlukan `ai:approve` (Admin, Lead) dan juga izin untuk perubahan yang dibuat usulan tersebut.

**Sumber:** `web/src/features/ai/AiConsolePage.tsx`, `api/app/ai/agents/planner.py`, `api/app/ai/agents/triage.py`, `api/app/ai/agents/remediation.py`, `api/app/ai/agents/reporter.py`, `api/app/ai/agents/spec.py`, `api/app/ai/agents/apk_review.py`, `api/app/ai/agents/compliance.py`, `api/app/routers/ai.py` (`approve_proposal`), `api/app/rbac.py` (`AI_PROPOSE`, `AI_APPROVE`)

### 8.2 Meminta usulan dari AI

#### T-AI-01 Meminta usulan dari agen

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer (izin `ai:propose`).
**Sebelum memulai:** Lapisan AI diaktifkan; jika tidak, **Propose with AI** dinonaktifkan dan strip status menyebutkan alasannya.

1. Pilih **AI Console** di bilah sisi (atau tekan `g` lalu `i`).
2. Di kepala halaman, pilih **Propose with AI**. Dialog **Propose with AI** terbuka.
3. Di **Agent**, pilih agen. Masing-masing menampilkan apa yang diusulkannya.
4. Pilih subjeknya (temuan, target, atau proyek, bergantung pada agennya). Untuk agen yang mendukungnya, **Propose for** menawarkan **One finding** atau **A whole project** (T-AI-02).
5. Opsional: buka **See what the model receives** untuk membaca tugas dan data serta instruksi tetapnya, dan apakah ada yang ditutupi.
6. Pilih **Generate proposal**.

**Hasil:** "Proposal generated" muncul bersama "Review it below, then approve or reject." Usulan tercantum di bawah **Proposals** dengan status **Pending**.
**Sumber:** `web/src/features/ai/AiConsolePage.tsx` (`NewProposalButton`), `web/src/features/ai/PromptPreview.tsx`, `api/app/routers/ai.py` (`create_proposal`, `preview_proposal`)

#### T-AI-02 Meminta usulan untuk seluruh proyek

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer (izin `ai:propose`).
**Sebelum memulai:** Lapisan AI diaktifkan, dan proyek memiliki temuan yang masih memerlukan keputusan.

1. Di dialog **Propose with AI**, pilih agen yang mengusulkan untuk temuan.
2. Di bawah **Propose for**, pilih **A whole project**, lalu pilih **Project**. Dialog menghitung temuan yang memerlukan usulan.
3. Pilih tombol yang menyebutkan jumlahnya ("Propose for <n> findings"). Satu permintaan dari dialog ini mencakup paling banyak 25 temuan, dimulai dari yang paling parah; minta lagi untuk sisanya (server menerima paling banyak 50 per permintaan).

**Hasil:** Sebuah pesan menyebutkan berapa banyak usulan yang dibuat; masing-masing menunggu keputusannya sendiri. Jika tidak ada temuan yang memerlukan usulan, dialog menyatakannya.
**Sumber:** `web/src/features/ai/AiConsolePage.tsx` (`BATCH_SIZE`), `api/app/routers/ai.py` (`create_batch`), `api/app/ai/service.py` (`BATCH_MAX`)

#### T-AI-03 Mengusulkan pemetaan kepatuhan dari suatu temuan

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer (izin `ai:propose`).
**Sebelum memulai:** Lapisan AI diaktifkan.

1. Buka temuan.
2. Di bagian **Compliance**, pilih **Propose a mapping** (atau **Propose again**).

**Hasil:** "Mapping proposed" muncul; usulan menunggu di **AI Console** dan temuan tidak berubah sampai seseorang menyetujuinya.
**Sumber:** `web/src/features/findings/ComplianceCard.tsx`, `api/app/ai/agents/compliance.py`

### 8.3 Memutuskan usulan

#### T-AI-04 Menyetujui usulan

**Siapa yang dapat melakukan:** Admin, Lead (izin `ai:approve`). Hanya orang yang sudah masuk.
**Sebelum memulai:** Ada usulan berstatus **Pending**. Peran Anda juga memiliki izin untuk perubahan yang dibuat usulan tersebut.

1. Buka **AI Console**.
2. Di bawah **Proposals**, pilih **Pending**.
3. Temukan usulan tersebut. Usulan yang tertunda terbuka dengan detailnya ditampilkan di bawahnya; tombol panah (**Toggle details**) menyembunyikan dan menampilkannya.
4. Baca nilai yang diusulkan dan alasannya.
5. Pilih **Approve**.

**Hasil:** "Proposal approved" muncul. Usulan menampilkan **Applied** (perubahan telah dituliskan) atau **Approved** (konten bersifat saran, tidak ada yang diterapkan), dengan nama Anda sebagai peninjau.
**Jika terjadi masalah:** lihat TS-21.
**Sumber:** `web/src/features/ai/AiConsolePage.tsx`, `api/app/routers/ai.py` (`approve_proposal`), `api/app/ai/types.py` (`ProposalStatus`)

#### T-AI-05 Menolak usulan

**Siapa yang dapat melakukan:** Admin, Lead (izin `ai:approve`). Hanya orang yang sudah masuk.
**Sebelum memulai:** Ada usulan berstatus **Pending**.

1. Pada usulan yang tertunda, pilih **Reject**. Dialog **Reject this proposal** terbuka.
2. Opsional: pilih alasan umum (misalnya "Not supported by the evidence") atau ketik alasan di **Reason**. Alasan tersebut disimpan bersama keputusan.
3. Pilih **Reject proposal**.

**Hasil:** "Proposal rejected" muncul; tidak ada yang berubah. Alasan masuk ke catatan pengawasan dan membantu menyempurnakan agen.
**Sumber:** `web/src/features/ai/AiConsolePage.tsx` (`RejectButton`), `api/app/routers/ai.py` (`reject_proposal`)

#### T-AI-06 Mempromosikan panduan remediasi yang disetujui ke pustaka

**Siapa yang dapat melakukan:** Admin (izin `system:manage`). Hanya orang yang sudah masuk.
**Sebelum memulai:** Usulan Remediation telah disetujui (T-AI-04).

1. Pada usulan Remediation yang telah disetujui, pilih **Promote to library**.
2. Di dialog **Promote to the resolution library**, pilih **Promote** (atau **Replace existing entry** jika kelemahan tersebut sudah memiliki entri untuk tumpukan teknologi itu).

**Hasil:** "Added to the resolution library" muncul: temuan dan laporan setiap proyek kini membaca panduan ini untuk kelemahan (CWE) dan tumpukan teknologi tersebut.
**Sumber:** `web/src/features/ai/AiConsolePage.tsx` (`PromoteToLibrary`), `api/app/routers/ai.py` (`promote_proposal`)

### 8.4 Mempertanggungjawabkan apa yang dilakukan AI

#### T-AI-07 Mengekspor catatan pengawasan AI

**Siapa yang dapat melakukan:** Admin, Lead (izin `ai:propose` dan `audit:read`).
**Sebelum memulai:** Ada usulan yang dibuat dalam periode yang Anda pilih.

1. Buka **AI Console**.
2. Di panel **What the proposals came to**, pilih **Period**.
3. Pilih **Oversight record**.

**Hasil:** Berkas CSV terunduh dengan setiap usulan dalam periode tersebut: siapa yang meminta, model mana yang menjawab dan di mana, serta siapa yang memutuskan. "Oversight record exported" muncul, atau "Nothing to export" jika tidak ada usulan yang dibuat.
**Sumber:** `web/src/features/ai/ImpactPanel.tsx` (`OversightExport`), `api/app/routers/ai.py` (`ai_oversight`)

## 9. Laporan dan dokumen

### 9.1 Jenis, format, dan bahasa laporan

Setiap laporan dibuat dari temuan tersimpan yang sama milik satu proyek, untuk semua targetnya atau target yang Anda pilih. Laporan disimpan sebagaimana dibuat dan tidak pernah berubah; ketika temuan berubah sesudahnya, laporan ditandai **Outdated** (jika tidak, **Up to date**) dan Anda dapat membuatnya ulang. Pada edisi tanpa laporan bebas tanda air (Community, dan lisensi uji coba/trial), laporan PDF dan Word memuat tanda air; ekspor data tidak pernah memuatnya.

| Laporan | Untuk | Format |
|---|---|---|
| **Executive summary** | Postur risiko untuk pimpinan | PDF, Word (DOCX), JSON |
| **Technical report** | Setiap temuan, secara lengkap | PDF, Word (DOCX), SARIF, JSON |
| **Tracker export** | Lembar kerja atau pelacak isu | CSV, Excel (XLSX), Jira JSON, JSON |
| **Delta report** | Perubahan sejak laporan sebelumnya | PDF, Word (DOCX), JSON |
| **Closure letter** | Surat resmi penutupan asesmen | PDF, Word (DOCX) |

Setiap laporan dapat dibuat dalam **English** atau **Bahasa Indonesia**.

**Sumber:** `api/app/enums.py` (`ReportKind`, `ReportFormat`, `ReportLang`, `REPORT_FORMATS`), `web/src/lib/labels.ts` (`REPORT_KIND`, `REPORT_FORMAT`, `REPORT_LANG`), `api/app/models.py` (`Report`), `api/app/routers/reports.py` (`create_report`), `api/app/reporting/generate.py` (`watermark_html`, `watermark_docx`), `web/src/features/reports/ReportsPanel.tsx` (`Freshness`)

### 9.2 Membuat dan mengunduh laporan

#### T-RPT-01 Membuat laporan

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `reports:generate`).
**Sebelum memulai:** Temuan telah ditriase sejauh yang diperlukan laporan; untuk laporan akhir, selesaikan triase terlebih dahulu.

1. Buka halaman proyek.
2. Di panel **Reports** (kolom kiri, berlabel "Deliverables"), pilih **Generate report** di kanan atas.
3. Di menu, pilih jenis laporan. Dialog **Generate report** terbuka dengan jenis tersebut terpilih di **Report**.
4. Jika proyek memiliki lebih dari satu target, pilih di bawah **Targets**: biarkan **All targets**, atau centang hanya target yang harus dicakup laporan.
5. Pilih **Format**.
6. Pilih **Language**.
7. Pilih **Generate**.

**Hasil:** "Report generated" muncul beserta jenis, format, dan cakupannya. Laporan tercantum di bawah **Latest** dengan status **Up to date**.
**Jika terjadi masalah:** lihat TS-22.
**Sumber:** `web/src/features/reports/GenerateReportDialog.tsx`, `web/src/features/reports/ReportsPanel.tsx`, `api/app/routers/reports.py` (`create_report`)

#### T-RPT-02 Membuat laporan delta terhadap laporan sebelumnya

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `reports:generate`).
**Sebelum memulai:** Ada laporan sebelumnya yang mencakup target yang Anda pilih.

1. Di panel **Reports**, pilih **Generate report**.
2. Di menu, pilih **Delta report**.
3. Pilih **Targets**, **Format**, dan **Language** seperti pada T-RPT-01.
4. Di **Compare against**, biarkan **Most recent report** atau pilih laporan sebelumnya. Hanya laporan yang mencakup target terpilih yang tercantum.
5. Pilih **Generate**.

**Hasil:** Laporan delta mencantumkan apa yang berubah sejak laporan pembandingnya.
**Sumber:** `web/src/features/reports/GenerateReportDialog.tsx`, `api/app/routers/reports.py` (`create_report`, `_covers`)

#### T-RPT-03 Mengunduh laporan

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer, Client viewer (izin `reports:read`).
**Sebelum memulai:** Laporan telah dibuat (T-RPT-01).

1. Buka halaman proyek dan temukan panel **Reports**.
2. Jika proyek memiliki laporan sebelumnya, pilih **Latest** (laporan terbaru dari setiap kombinasi jenis, format, bahasa, dan cakupan target) atau **History** (setiap laporan yang pernah dibuat, terbaru lebih dulu).
3. Pilih **Download** pada baris laporan (atau ikon unduhnya, yang ditampilkan di **History** dan di samping **Regenerate**).

**Hasil:** Berkas terunduh dengan nama yang tersimpan.
**Sumber:** `web/src/features/reports/ReportsPanel.tsx` (`DownloadLink`), `api/app/routers/reports.py` (`download_report`)

#### T-RPT-04 Membuat ulang laporan yang usang

**Siapa yang dapat melakukan:** Admin, Lead, Tester (izin `reports:generate`).
**Sebelum memulai:** Ada laporan yang ditandai **Outdated**.

1. Di panel **Reports**, temukan laporan yang ditandai **Outdated**.
2. Pada barisnya, pilih **Regenerate**.

**Hasil:** "Report generated" muncul. Laporan baru menampilkan **Up to date**; laporan sebelumnya tetap ada di **History**. Laporan yang masih mutakhir juga dapat dibuat ulang: pilih tombol menu di ujung barisnya (tiga titik), lalu **Regenerate**.
**Sumber:** `web/src/features/reports/ReportsPanel.tsx`, `web/src/features/reports/GenerateReportDialog.tsx`

### 9.3 Dokumen: RoE dan surat otorisasi

RoE yang ditandatangani dan surat otorisasi disimpan bersama proyek. Siapa pun yang dapat membaca proyek dapat mengunduh dokumennya; pengguna yang terikat pada suatu organisasi, seperti client viewer, hanya dokumen dari proyek organisasinya.

#### T-RPT-05 Mengunduh RoE atau surat otorisasi

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer, Client viewer (izin `projects:read`).
**Sebelum memulai:** RoE atau surat tersebut telah diunggah (T-TGT-07, T-TGT-04).

1. Untuk RoE: buka halaman proyek. Di panel **Rules of Engagement**, pilih nama berkasnya.
2. Untuk surat yang menunggu tinjauan: pilih **View letter** di panel **Verification** pada halaman target, atau pada baris surat di panel **Targets** proyek (hanya peran staf, karena client viewer tidak melihat target). Setelah surat disetujui, aplikasi web tidak lagi menautkannya (OI-10).

**Hasil:** Dokumen terunduh atau terbuka di tab baru, persis seperti saat diunggah.
**Sumber:** `web/src/features/projects/ProjectDetailPage.tsx` (`RoePanel`), `web/src/features/targets/TargetVerificationPanel.tsx`, `web/src/features/targets/SharedLetter.tsx`, `api/app/routers/documents.py` (`download_document`)

## 10. Bekerja sebagai client viewer

### 10.1 Apa yang Anda lihat, dan mengapa

Sebagai client viewer, Anda memantau asesmen atas organisasi Anda sendiri. Anda tergabung dalam tepat satu organisasi, dan RiftScope menampilkan proyek, temuan, laporan, dan dokumen organisasi tersebut, dan tidak ada yang lain.

| Anda dapat | Anda tidak dapat |
|---|---|
| Membuka **Overview**: temuan terbuka; di bawah **Needs attention**, temuan kritis dan tinggi yang belum terselesaikan, perbaikan yang diklaim, dan jendela proyek yang akan tertutup; rantai otorisasi; akses Anda | Melihat target, pemindaian, jadwal, atau AI Console |
| Membuka **Projects** serta detail, RoE, dan laporan setiap proyek | Melihat data organisasi lain mana pun |
| Membuka **Findings**: tingkat keparahan, status, bukti (disamarkan), remediasi, pemetaan kepatuhan, isu yang tertaut | Mengubah temuan apa pun, merencanakan apa pun, atau menyetujui apa pun |
| Mengunduh laporan dan RoE; mengekspor temuan sebagai CSV | Melihat alamat email atau peran anggota tim (penanggung jawab ditampilkan sebagai nama) |

*Mengapa.* Temuan klien bersifat rahasia bagi klien tersebut. Karena itu RiftScope membatasi setiap permintaan di sisi server: akun client viewer yang tidak memiliki organisasi tidak melihat apa pun, bukan melihat semuanya; proyek atau temuan milik organisasi lain dijawab seolah-olah tidak ada; dan single sign-on tidak pernah membuat client viewer dengan sendirinya. Jika Anda tidak melihat apa pun, mintalah administrator yang membuat akun Anda untuk memeriksa organisasi Anda.

**Sumber:** `api/app/scoping.py`, `api/app/rbac.py` (`CLIENT_VIEWER`), `api/app/routers/documents.py`, `api/app/routers/findings.py` (`list_assignees`), `api/app/serializers.py` (`finding_out`), `api/app/routers/oidc.py`, `web/src/pages/OverviewPage.tsx`

### 10.2 Memantau asesmen Anda

#### T-CV-01 Meninjau proyek dan laporan organisasi Anda

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer, Client viewer (izin `projects:read` dan `reports:read`). Bab ini menjelaskannya sebagaimana dilihat oleh client viewer.
**Sebelum memulai:** Akun Anda telah ditetapkan ke organisasi Anda; jika tidak, Anda tidak melihat apa pun.

1. Pilih **Projects** di bilah sisi.
2. Pilih sebuah proyek. Halamannya menampilkan **Details** (tingkat kekritisan dan jendela), **Rules of Engagement**, **Destructive testing** (apakah proyek mengizinkannya), dan **Reports**.
3. Unduh laporan (T-RPT-03) atau RoE (T-RPT-05).

**Hasil:** Anda memiliki hasil kerja terkini. Laporan yang ditandai **Outdated** dibuat sebelum temuan berubah; mintalah laporan baru kepada pimpinan asesmen Anda.
**Sumber:** `web/src/features/projects/ProjectDetailPage.tsx`, `web/src/features/reports/ReportsPanel.tsx`

#### T-CV-02 Meninjau temuan dan cara perbaikannya

**Siapa yang dapat melakukan:** Admin, Lead, Tester, Developer, Client viewer (izin `findings:read`). Bab ini menjelaskannya sebagaimana dilihat oleh client viewer.
**Sebelum memulai:** Akun Anda telah ditetapkan ke organisasi Anda.

1. Di **Overview**, pilih baris tentang temuan kritis atau tinggi yang belum terselesaikan, atau pilih **Findings** di bilah sisi.
2. Lakukan filter seperti pada T-FND-01, misalnya **Needs work** di daftar status.
3. Pilih sebuah temuan.
4. Baca tingkat keparahan, status **Lifecycle**, bukti, remediasi, dan, jika ada, isu yang tertaut.

**Hasil:** Anda melihat posisi setiap temuan. Status dijelaskan di Lampiran B.
**Sumber:** `web/src/features/findings/FindingsPage.tsx`, `web/src/features/findings/FindingDetailDialog.tsx`

## 11. Akun Anda

### 11.1 Mengganti kata sandi

#### T-ACC-01 Mengganti kata sandi Anda

**Siapa yang dapat melakukan:** Semua orang (tidak memerlukan izin). Hanya orang yang sudah masuk. Akun yang hanya masuk dengan SSO tidak memiliki kata sandi di sini dan tidak melihat item menu tersebut.
**Sebelum memulai:** Anda mengetahui kata sandi Anda saat ini.

1. Di bagian bawah bilah sisi, pilih nama Anda untuk membuka **Account menu**.
2. Pilih **Change password**.
3. Di **Current password**, ketik kata sandi Anda saat ini.
4. Di **New password**, ketik kata sandi baru dengan sekurang-kurangnya 12 karakter.
5. Di **New password again**, ketik sekali lagi.
6. Pilih **Change password**.

**Hasil:** "Password changed" muncul bersama "Your other sessions were signed out." Anda tetap masuk di sini.
**Jika terjadi masalah:** lihat TS-19.
**Sumber:** `web/src/features/account/ChangePasswordDialog.tsx`, `web/src/components/layout/AppShell.tsx`, `api/app/routers/auth.py` (`change_password`), `api/app/security.py` (`MIN_PASSWORD_LENGTH`)

### 11.2 Menggunakan token API untuk skrip dan pipeline

Token API memungkinkan skrip atau pipeline CI memanggil RiftScope atas nama Anda, dengan izin peran Anda. Token dikirim sebagai `Authorization: Bearer rs_…`. Token dapat merencanakan pemindaian dan membaca hasil, tetapi tidak pernah dapat menyetujui atau memberikan izin apa pun: persetujuan selalu memerlukan orang yang sudah masuk. Token **Read-only** hanya dapat membuat permintaan baca (`GET`, `HEAD`, dan `OPTIONS`). Token berhenti berfungsi ketika dicabut (T-ACC-03) atau ketika kedaluwarsa. Jika administrator menonaktifkan akun Anda, semua token Anda yang masih berfungsi dicabut, dan token itu tetap dicabut jika akun diaktifkan kembali: buat token baru (T-ACC-02). Jika token ditolak, lihat TS-24.

#### T-ACC-02 Membuat token API

**Siapa yang dapat melakukan:** Semua orang (tidak memerlukan izin). Hanya orang yang sudah masuk.
**Sebelum memulai:** Edisi Anda mencakup token API (Standard atau lebih tinggi). Anda memiliki kurang dari 25 token aktif.

1. Buka **Account menu**.
2. Pilih **API tokens**. Halaman **API tokens** terbuka.
3. Di kepala halaman, pilih **Create token**. Dialog **Create API token** terbuka.
4. Di **Name**, sebutkan tempat token akan digunakan, misalnya "GitLab pipeline".
5. Di **Expires after**, pilih **30 days**, **90 days** (bawaan), **180 days**, atau **1 year (the maximum)**.
6. Opsional: centang **Read-only**.
7. Pilih **Create token**. Dialog **Copy your token now** menampilkan token.
8. Pilih **Copy**.
9. Simpan token di penyimpanan rahasia pipeline Anda.
10. Pilih **Done** (sebelum Anda memilih **Copy**, tombol ini bertuliskan **I have copied it**).

**Hasil:** Token tercantum di bawah **Your tokens** dengan status **Active**, beserta prefiks, akses (read-only atau read + write), masa berlaku, dan penggunaan terakhirnya. RiftScope hanya menyimpan hash: token tidak pernah ditampilkan lagi. Jika token hilang, cabut token tersebut dan buat yang baru.
**Sumber:** `web/src/features/account/ApiTokensPage.tsx` (`CreateTokenDialog`), `api/app/routers/api_tokens.py` (`create_token`), `api/app/api_tokens.py`

#### T-ACC-03 Mencabut token API

**Siapa yang dapat melakukan:** Semua orang (tidak memerlukan izin). Admin juga dapat mencabut token pengguna lain di bawah **Other users' tokens**.
**Sebelum memulai:** Token berstatus **Active**.

1. Buka **Account menu**.
2. Pilih **API tokens**.
3. Di bawah **Your tokens**, pilih **Revoke** pada baris token tersebut.
4. Di dialog, pilih **Revoke token**.

**Hasil:** "Token “<name>” revoked" muncul bersama "It stopped working immediately." Token tetap tercantum dengan status **Revoked**.
**Sumber:** `web/src/features/account/ApiTokensPage.tsx`, `api/app/routers/api_tokens.py` (`revoke_token`), `api/app/api_tokens.py` (`revoke_all`), `api/app/routers/users.py` (`update_user`)

### 11.3 Notifikasi

Versi ini tidak memiliki pengaturan notifikasi pribadi (OI-07). Notifikasi dikirim ke kanal (URL webhook atau daftar penerima email) yang dikonfigurasi Admin di **Notifications** (RS-AM §5). Sebuah kanal dapat berlangganan peristiwa berikut:

- pemindaian selesai (completed, failed, killed, atau cancelled);
- rencana pemindaian menunggu persetujuan;
- temuan yang telah ditutup sebagai diperbaiki terlihat lagi;
- penerimaan risiko akan kedaluwarsa dalam 7 hari;
- penerimaan risiko telah kedaluwarsa dan temuan terbuka kembali.

Untuk menerimanya, mintalah administrator menambahkan alamat Anda ke sebuah kanal. Di aplikasi, **Overview** › **Needs attention** menampilkan apa yang menunggu Anda (T-GS-04).

**Sumber:** `api/app/notify.py` (`EVENTS`), `api/app/routers/notifications.py`, `api/app/models.py` (`NotificationChannel`)

### 11.4 Memilih tema

#### T-ACC-04 Memilih tema terang, gelap, atau mengikuti sistem

**Siapa yang dapat melakukan:** Semua orang (tidak memerlukan izin).
**Sebelum memulai:** Anda sudah masuk.

1. Buka **Account menu**.
2. Di bawah **Theme**, pilih **System** (mengikuti sistem operasi Anda), **Light**, atau **Dark**.

**Hasil:** Antarmuka langsung berubah. Pilihan tersebut disimpan di peramban ini. Anda juga dapat berganti tema secara bergiliran dengan tombol tema di sisi kanan bilah atas, atau menggunakan **Light theme**, **Dark theme**, atau **Match system theme** di menu perintah.
**Sumber:** `web/src/components/layout/AppShell.tsx`, `web/src/lib/theme.ts`, `web/src/components/layout/CommandPalette.tsx`

## 12. Pemecahan masalah dan FAQ

### 12.1 Cara membaca entri berikut

Setiap entri mengutip pesan persis seperti yang ditampilkan RiftScope. Bagian dalam kurung sudut, seperti `<status>`, mewakili nilai yang berubah-ubah. Sebagian besar pesan muncul dalam pesan singkat (toast) di kanan bawah layar, di atas bilah status, atau dalam kotak merah di dialog yang sedang Anda gunakan; penolakan yang disertai alasan mencantumkan setiap alasan di bawah pesannya. Jika halaman sama sekali tidak dapat dimuat, lihat TS-25.

**Sumber:** `web/src/lib/api.ts` (`errorMessage`, `errorReasons`), `web/src/lib/toast.ts`

### 12.2 Masuk dan akses

#### TS-01 Proses masuk ditolak

**Gejala:** "Invalid email or password", atau "Sign-in failed. Check your connection."
**Penyebab:** Email atau kata sandi salah. Akun yang terkunci (setelah kata sandi salah berulang kali) dan akun yang dinonaktifkan sengaja memberikan jawaban yang sama. Pesan kedua berarti peramban tidak dapat menjangkau RiftScope.
**Solusi:** Periksa Caps Lock dan ketik ulang. Setelah kegagalan berulang, tunggu hingga penguncian berakhir (secara bawaan 15 menit) atau hubungi administrator Anda. Untuk pesan kedua, periksa jaringan Anda.
**Sumber:** `api/app/routers/auth.py` (`login`, `_INVALID`), `web/src/features/auth/LoginPage.tsx`

#### TS-02 Tidak ada kolom kata sandi di halaman masuk

**Gejala:** Hanya **Continue with** … yang ditampilkan, atau "No sign-in method is enabled. Contact an administrator.", atau "Password login is disabled".
**Penyebab:** Instalasi Anda hanya mengizinkan single sign-on, atau tidak ada metode yang dikonfigurasi.
**Solusi:** Gunakan single sign-on (T-GS-02), atau hubungi administrator Anda (RS-AM §5).
**Sumber:** `web/src/features/auth/LoginPage.tsx`, `api/app/routers/auth.py`

#### TS-03 Single sign-on ditolak

**Gejala:** Setelah dari penyedia identitas, halaman masuk menampilkan salah satu dari: "Your SSO identity isn't provisioned in RiftScope. Ask an administrator to add you.", "Your identity provider hasn't verified your email address.", "This email is already linked to another SSO identity.", "Every tester seat of this RiftScope license is taken. Ask an administrator to free one or add seats.", "This account has been disabled.", "Single sign-on didn't complete. Try again." atau "Single sign-on returned an invalid token."
**Penyebab:** Tidak ada akun RiftScope yang cocok dengan Anda (client viewer tidak pernah dibuat secara otomatis), email Anda belum diverifikasi di penyedia identitas, akun tersebut tertaut ke identitas lain, tidak ada seat (kuota pengguna) yang kosong, atau akun dinonaktifkan.
**Solusi:** Lakukan apa yang disebutkan pesan; sebagian besar memerlukan administrator Anda (RS-AM §5 dan §6).
**Sumber:** `web/src/features/auth/LoginPage.tsx` (`SSO_ERRORS`), `api/app/routers/oidc.py`

#### TS-04 "Missing permission"

**Gejala:** "Missing permission: <permission>", atau "Not available to client viewers".
**Penyebab:** Peran Anda tidak mencakup izin yang diperlukan tindakan tersebut (§2.3).
**Solusi:** Mintalah bantuan orang yang perannya memiliki izin tersebut (Lampiran C), atau tanyakan peran Anda kepada administrator.
**Sumber:** `api/app/deps.py` (`require`), `api/app/entitlements.py` (`staff_only`)

#### TS-05 "Your session ended"

**Gejala:** "Your session ended" bersama "Sign in again to pick up where you left off.", atau suatu permintaan dijawab "Session is no longer valid" atau "Not authenticated".
**Penyebab:** Sesi kedaluwarsa (secara bawaan 8 jam), Anda keluar di tempat lain, kata sandi, peran, atau organisasi Anda berubah, atau akun dinonaktifkan.
**Solusi:** Masuk kembali; Anda kembali ke halaman tempat Anda berada sebelumnya.
**Sumber:** `web/src/main.tsx` (`onRequestError`), `api/app/deps.py` (`get_current_user`)

### 12.3 Proyek, target, dan otorisasi

#### TS-06 Proyek tidak dapat dibuat atau diubah

**Gejala:** "The window must end after it starts" (atau "Must be after the window opens." di formulir), "Organization not found", atau "A closed project cannot be changed".
**Penyebab:** Jendela berakhir sebelum dimulai; organisasi tidak ada atau bukan organisasi yang boleh Anda lihat; proyek sudah ditutup.
**Solusi:** Perbaiki jendelanya. Mintalah Admin menambahkan organisasi tersebut. Proyek yang sudah ditutup tetap tertutup: buka proyek baru.
**Sumber:** `api/app/routers/projects.py`, `web/src/features/projects/ProjectsPage.tsx`

#### TS-07 Proyek atau target tidak dapat dihapus

**Gejala:** "A scan is running or queued in this project; wait for it or stop it", "An app analysis is still running in this project; wait for it to finish", "A scan is running or queued on this target; wait for it or stop it", atau "Targets of a closed project are frozen".
**Penyebab:** Penghapusan akan menghilangkan catatan yang masih ditulis oleh mesin; target dari proyek yang sudah ditutup tidak dapat diubah.
**Solusi:** Hentikan pemindaian (T-SCN-08) atau tunggu, lalu coba lagi. Target dari proyek yang sudah ditutup disimpan sebagai catatan asesmen.
**Sumber:** `api/app/routers/projects.py` (`delete_project`), `api/app/routers/targets.py` (`delete_target`)

#### TS-08 Pemeriksaan kepemilikan gagal

**Gejala:** "Verification failed" bersama salah satu dari: "No TXT record found at <name>", "<name> has TXT records but none contain the token", "Could not fetch <url>: <reason>", "<url> returned HTTP <status>" atau "<url> did not contain the token". Status menampilkan **Check failed**. Atau "Target is already verified".
**Penyebab:** Record atau berkas belum diterbitkan, berisi nilai yang berbeda, atau target tidak dapat dijangkau menurut aturan alamat proyek.
**Solusi:** Bandingkan dengan nilai di panel **Verification**, tunggu propagasi DNS, pastikan berkas disajikan dengan HTTP 200, lalu jalankan pemeriksaan lagi. Untuk alamat privat, gunakan surat (T-TGT-04).
**Sumber:** `api/app/verification.py`, `api/app/routers/targets.py` (`_run_check`)

#### TS-09 Surat tidak dapat disetujui

**Gejala:** "A reviewer who neither uploaded the letter nor registered its targets must approve it", "No letter is awaiting review" atau "No targets are awaiting review on this letter".
**Penyebab:** Anda mengunggah surat tersebut atau mendaftarkan salah satu targetnya (aturan empat mata), atau surat tersebut sudah diputuskan.
**Solusi:** Mintalah Lead atau Admin lain untuk menyetujuinya (T-TGT-06).
**Sumber:** `api/app/routers/targets.py` (`_require_independent_reviewer`, `approve_letter`, `approve_shared_letter`)

#### TS-10 Target tidak dapat ditambahkan

**Gejala:** "Cannot add targets to a closed project", "Paste at least one target", "At most <n> targets per paste" (batasnya 256), "That base URL is already a target here", "Targets changed while adding; check again and retry", atau "This install's <edition> edition allows <n> <limit>, and <m> are in use" (di sini batasnya adalah target aktif).
**Penyebab:** Proyek sudah ditutup, tempelan kosong atau terlalu panjang, target sudah ada, seseorang menambahkan target pada saat yang sama, atau batas target aktif lisensi telah tercapai.
**Solusi:** Perbaiki tempelan dan coba lagi. Untuk batas lisensi, tutup proyek yang sudah selesai (targetnya tidak lagi dihitung) atau hubungi administrator Anda (RS-AM §7).
**Sumber:** `api/app/routers/targets.py` (`create_target`, `bulk_create_targets`), `api/app/entitlements.py` (`assert_limit`)

#### TS-11 Unggahan dokumen ditolak

**Gejala:** "Upload a PDF, PNG, JPEG or plain-text file", "The uploaded file is empty", "File exceeds 15 MB", "Choose at least one target for the letter" atau "Already verified: <hosts>".
**Penyebab:** Dokumen RoE dan surat harus berupa PDF, PNG, JPEG, atau teks biasa, tidak kosong, dan paling besar 15 MB; surat bersama memerlukan target yang belum terverifikasi.
**Solusi:** Konversi atau kompres berkasnya; hapus centang target yang sudah terverifikasi.
**Sumber:** `api/app/documents.py`, `api/app/routers/targets.py` (`upload_shared_letter`)

#### TS-12 Proyek tidak dapat diaktifkan

**Gejala:** "Upload the signed Rules of Engagement before activating", "Record who signed the RoE and the date before activating", "A closed project cannot be reactivated", atau "An active project keeps who signed the RoE and the date; correct them, do not clear".
**Penyebab:** Catatan RoE belum lengkap, atau proyek sudah ditutup.
**Solusi:** Selesaikan T-TGT-07, lalu aktifkan (T-TGT-08).
**Sumber:** `api/app/routers/projects.py` (`activate_project`, `update_project`)

### 12.4 Pemindaian

#### TS-13 Rencana pemindaian ditolak

**Gejala:** Di **Plan a scan**: "The gate refused this scan" (dari "Target is not actionable; scan refused") dengan alasan seperti "Target ownership is not verified"; atau "Scanning is halted by the kill switch"; atau "This plan has nothing to run: every selected check is switched off in Scan configuration (or none was selected)"; atau "Destructive testing is not authorized for this project; grant it on the project (after the RoE authorizes destructive testing) before requesting it".
**Penyebab:** Target tidak dapat ditindaklanjuti (§4.1), kill switch aktif, setiap pemeriksaan yang dipilih dinonaktifkan, atau proyek tidak memiliki izin destruktif. Penolakan oleh gerbang dicatat sebagai pemindaian **Blocked by gate**.
**Solusi:** Perbaiki setiap alasan yang tercantum (T-TGT-07 sampai T-TGT-10), lanjutkan pemindaian jika sesuai (T-SCN-09), pilih sekurang-kurangnya satu pemeriksaan, atau mintalah izin kepada Lead (T-SCN-13).
**Sumber:** `api/app/routers/scans.py` (`plan_scan`), `api/app/gate.py`, `web/src/features/scans/RunScanDialog.tsx` (`PlanRefusal`)

#### TS-14 Rencana pemindaian tidak dapat disetujui

**Gejala:** "The approval policy requires a second person: a plan cannot be approved by the user who requested it", "Target is no longer actionable", "This plan no longer says what would run", "This scan is not awaiting approval", "Destructive testing is no longer authorized for this project", atau "This action needs a signed-in person: API tokens cannot approve or grant".
**Penyebab:** Anda mengajukan rencana di bawah kebijakan orang kedua; gerbang tertutup sejak perencanaan; dasar penyusunan rencana telah berubah; seseorang sudah memutuskan; izin destruktif dicabut; atau token API mencoba menyetujui.
**Solusi:** Mintalah peninjau lain; perbaiki alasan penolakan gerbang; buat rencana lagi (T-SCN-03); setujui melalui aplikasi web sebagai diri Anda sendiri.
**Sumber:** `api/app/routers/scans.py` (`approve_scan`), `api/app/deps.py` (`require_human`)

#### TS-15 Spesifikasi tidak diterima untuk katalog fungsi

**Gejala:** "No API functions were found. Expecting endpoints like 'GET /path', an OpenAPI document, or a Postman collection.", "Could not parse this spec: <reason>", "The uploaded spec is empty" atau "Spec exceeds 15 MB".
**Penyebab:** Berkas tidak memuat fungsi API yang dapat dikenali, tidak dapat diurai, kosong, atau terlalu besar.
**Solusi:** Unggah berkas OpenAPI atau Postman, atau tempelkan baris seperti `GET /path`.
**Sumber:** `api/app/routers/specs.py`

#### TS-16 Pengujian destruktif tidak dapat diotorisasi

**Gejala:** Panel **Destructive testing** bertuliskan "Complete the signed Rules of Engagement first." atau "Only a manager can authorize destructive testing.", sakelar dinonaktifkan dengan penanda edisi, atau permintaan dijawab "Complete the signed Rules of Engagement before authorizing destructive testing" atau "A closed project cannot authorize destructive testing".
**Penyebab:** Dokumen RoE, penanda tangan, atau tanggalnya belum ada; peran Anda tidak memiliki `projects:manage`; edisi Anda tidak mencakup pengujian destruktif; atau proyek sudah ditutup.
**Solusi:** Selesaikan T-TGT-07; hubungi seorang Lead; tanyakan edisi kepada administrator Anda.
**Sumber:** `web/src/features/projects/ProjectDetailPage.tsx` (`DestructiveAuthPanel`), `api/app/routers/projects.py` (`authorize_destructive`)

### 12.5 Temuan, aplikasi, AI, dan laporan

#### TS-17 Perubahan temuan ditolak

**Gejala:** "Cannot move a finding from <status> to <status>", "Assign a user before moving to Assigned", "Unknown or inactive assignee", "Risk acceptance must expire in the future" atau "Cannot accept risk from <status>".
**Penyebab:** Langkah tersebut tidak diizinkan dari status saat ini (Lampiran B), belum ada penanggung jawab, atau tanggalnya tidak di masa depan.
**Solusi:** Gunakan tombol yang ditawarkan kartu **Lifecycle**; atur penanggung jawab terlebih dahulu; pilih tanggal yang lebih akhir.
**Sumber:** `api/app/routers/findings.py` (`update_finding`, `risk_accept`), `api/app/triage.py`

#### TS-18 Uji ulang ditolak

**Gejala:** "This finding has no automated check to retest (manual or engine finding)", "Only an open finding can be retested", "Target is not actionable; retest refused", "A scan is running on this target; retest when it has finished" atau "Scanning is halted by the kill switch".
**Penyebab:** Temuan tidak memiliki pemeriksaan bawaan di baliknya, temuan sudah terselesaikan, target tidak lolos gerbang, target sedang sibuk, atau pemindaian sedang dihentikan.
**Solusi:** Verifikasi secara manual (**Send to manual retest**, T-FND-04), tunggu pemindaian selesai, atau perbaiki alasan penolakan gerbang.
**Sumber:** `api/app/routers/findings.py` (`retest_finding_endpoint`), `api/app/scanning/retest.py` (`busy_reason`)

#### TS-19 Penggantian kata sandi ditolak

**Gejala:** "Current password is incorrect", "Too many wrong attempts. Try again later.", "Use at least <n> characters." (minimumnya 12) atau "The two new passwords are not the same."
**Penyebab:** Kata sandi saat ini salah (dihitung terhadap penguncian yang sama dengan percobaan masuk yang salah), akun terkunci, atau kata sandi baru tidak valid.
**Solusi:** Ketik ulang dengan cermat; setelah terkunci, tunggu lalu coba lagi.
**Sumber:** `api/app/routers/auth.py` (`change_password`), `web/src/features/account/ChangePasswordDialog.tsx`

#### TS-20 Unggahan atau analisis APK ditolak

**Gejala:** "Other APKs are being analysed right now. Try again in a minute.", "This APK is <package>, not <host>. Add it to the project as its own mobile app.", "<package> is not a target of this project yet, and adding a target needs <permission>. Ask a lead to add the app first.", "Cannot analyse a build in a closed project", "This APK's package name is not a valid Android application id" atau "This file could not be analysed (<error>)".
**Penyebab:** Kapasitas analisis sedang penuh, berkas tersebut adalah aplikasi lain, aplikasi belum menjadi target dan peran Anda tidak dapat menambahkannya, proyek sudah ditutup, atau berkas bukan APK yang valid.
**Solusi:** Coba lagi dalam satu menit; unggah APK di halaman aplikasi yang benar atau mintalah Lead menambahkan aplikasi tersebut (T-APK-01); periksa berkasnya.
**Sumber:** `api/app/routers/apk.py`

#### TS-21 Usulan AI tidak dapat disetujui atau dibuat

**Gejala:** "Approving this proposal requires <permission>", penolakan yang menyebutkan alasannya (misalnya "this finding's severity was confirmed by a person and a proposal does not replace it; reject this proposal, or change the rating with Confirm severity"), atau konsol menampilkan "AI is misconfigured: <error>".
**Penyebab:** Peran Anda tidak memiliki izin untuk perubahan tersebut; subjeknya berubah setelah usulan dibuat; atau lapisan AI tidak disiapkan dengan benar.
**Solusi:** Hubungi Lead atau Admin; tolak usulan yang sudah usang dan minta usulan baru; beri tahu administrator Anda (RS-AM §5).
**Sumber:** `api/app/routers/ai.py` (`approve_proposal`), `api/app/ai/agents/triage.py`, `web/src/features/ai/AiConsolePage.tsx`

#### TS-22 Laporan tidak dapat dibuat

**Gejala:** "PDF rendering unavailable: <reason>", "The base report does not cover every selected target", atau "Pick at least one target." di dialog.
**Penyebab:** Perender PDF tidak tersedia di server; laporan dasar untuk delta mencakup lebih sedikit target; tidak ada target yang dicentang.
**Solusi:** Pilih format lain dan beri tahu administrator Anda; pilih laporan dasar yang mencakup target-target tersebut; centang sebuah target.
**Sumber:** `api/app/routers/reports.py` (`create_report`), `web/src/features/reports/GenerateReportDialog.tsx`

### 12.6 Lisensi, token, dan server

#### TS-23 Fitur atau batas ditolak oleh lisensi

**Gejala:** Suatu kontrol dinonaktifkan dengan penanda edisi, atau permintaan dijawab "<feature> needs <where>; this install runs <edition>" (dengan `<where>` berupa "the <edition> edition or above", atau untuk analisis aplikasi seluler "Enterprise, or the Mobile add-on for Standard and Professional"), "<feature> is not included in this license" atau "This install's <edition> edition allows <n> <limit>, and <m> are in use".
**Penyebab:** Edisi atau lisensi instalasi Anda tidak mencakup fitur tersebut, atau suatu batas telah habis. Kontrol keselamatan dan data yang sudah ada tidak pernah terpengaruh.
**Solusi:** Hubungi administrator Anda (RS-AM §7).
**Sumber:** `api/app/entitlements.py` (`_feature_message`, `assert_limit`), `web/src/features/licensing/EditionBadge.tsx`

#### TS-24 Token API ditolak

**Gejala:** "Invalid, expired or revoked API token", "This API token is read-only: it can only make GET requests", "You already have <n> active tokens; revoke one first" (batasnya 25), atau "This action needs a signed-in person: API tokens cannot approve or grant".
**Penyebab:** Token salah, kedaluwarsa, atau dicabut (administrator yang menonaktifkan akun Anda mencabut token Anda, dan token itu tetap dicabut ketika akun diaktifkan kembali); token read-only mencoba mengubah sesuatu; Anda telah mencapai batas token; atau tindakan tersebut berupa persetujuan atau pemberian izin.
**Solusi:** Buat token baru (T-ACC-02), gunakan token read + write, cabut token yang tidak terpakai (T-ACC-03), atau lakukan persetujuan melalui aplikasi web.
**Sumber:** `api/app/api_tokens.py` (`authenticate`, `revoke_all`), `api/app/routers/api_tokens.py` (`create_token`), `api/app/deps.py` (`require_human`)

#### TS-25 Server sibuk, atau halaman tidak dapat dimuat

**Gejala:** "The server is busy. Try again in a moment.", atau halaman menampilkan "This page couldn't be loaded".
**Penyebab:** Server menerima permintaan sedikit demi sedikit karena beban berat, atau RiftScope telah diperbarui sejak Anda membuka tab tersebut.
**Solusi:** Tunggu sebentar lalu coba lagi; muat ulang halaman. Jika masalah berlanjut, beri tahu administrator Anda.
**Sumber:** `api/app/admission.py` (`BUSY`), `web/src/components/layout/RouteErrorBoundary.tsx`

### 12.7 Mengapa saya tidak bisa…

- *…memulai pemindaian pada target yang baru saya tambahkan?* Gerbang memerlukan kepemilikan yang terverifikasi, target yang siap, proyek aktif dengan RoE yang ditandatangani, dan jendela yang terbuka (§4.1). Panel **Gate** target mencantumkan apa yang belum terpenuhi.
- *…melihat tombol Run scan?* Tombol itu hanya muncul pada target yang dapat ditindaklanjuti dan hanya untuk peran dengan `scans:run`.
- *…menyetujui rencana pemindaian saya sendiri?* Kebijakan persetujuan instalasi Anda mensyaratkan orang kedua (§5.2). Di bawah kebijakan bawaan (**Anyone**), Anda dapat menyetujuinya.
- *…menyetujui surat yang saya unggah?* Aturan empat mata: peninjau yang tidak mengunggah surat maupun mendaftarkan targetnya yang harus menyetujuinya (T-TGT-06).
- *…memindai alamat IP internal?* Alamat privat, loopback, link-local, alamat yang dicadangkan, dan alamat metadata cloud ditolak kecuali proyek mencatat bahwa RoE mengotorisasinya. Aplikasi web tidak memiliki kontrol untuk hal ini (OI-02); hubungi administrator Anda.
- *…mengaktifkan pemeriksaan destruktif?* Pemeriksaan tersebut memerlukan izin proyek (T-SCN-13), opt-in per pemindaian (T-SCN-14), dan edisi yang mencakupnya. Dalam build ini, pemeriksaan tersebut tidak mengirim apa pun (§5.9).
- *…melihat saran AI diterapkan?* Usulan tidak mengubah apa pun sampai Lead atau Admin menyetujuinya (T-AI-04).
- *…mengubah jendela atau nama proyek?* Aplikasi web tidak menyediakannya dalam versi ini (OI-03).
- *…menguji ulang temuan ini?* Hanya temuan dari pemeriksaan bawaan yang dapat diuji ulang secara otomatis; temuan lainnya diverifikasi secara manual (T-FND-04).
- *…melihat target atau pemindaian sebagai client viewer?* Client viewer hanya melihat temuan, laporan, dan dokumen organisasinya sendiri (bab 10).
- *…mendapatkan "no findings" dari pemindaian target yang senyap?* Pemindaian yang tidak mendapat jawaban berakhir sebagai **Failed**, tidak pernah sebagai hasil bersih (§5.2).
- *…mempertahankan temuan tetap tertutup?* Pemindaian berikutnya yang melihatnya lagi akan membukanya kembali, dan penerimaan risiko yang kedaluwarsa mengembalikannya ke **Open** (T-FND-07).

**Sumber:** `api/app/gate.py`, `api/app/scanning/settings.py`, `api/app/routers/targets.py`, `api/app/scanning/policy.py`, `api/app/scanning/destructive.py`, `api/app/routers/findings.py`, `docs/scan-flow.md`

## Lampiran A. Pintasan keyboard

Pintasan satu tombol diabaikan selama Anda mengetik di suatu kolom dan selama dialog terbuka. Di Mac, `⌘` menggantikan `Ctrl`. Tekan `?` di RiftScope untuk melihat daftar yang sama, terbatas pada halaman yang dapat dibuka oleh peran Anda.

| Tombol | Tindakan | Tempat berlakunya |
|---|---|---|
| `Ctrl` `K` / `⌘` `K` | Membuka atau menutup menu perintah | Di mana saja, juga saat mengetik |
| `?` | Menampilkan lembar pintasan keyboard | Halaman mana pun |
| `[` | Menciutkan atau melebarkan bilah sisi | Halaman mana pun (layar lebar) |
| `/` | Menempatkan kursor di kolom pencarian daftar | **Projects**, **Targets**, **Findings**, **Scans**, **Users**, **Audit log** |
| `Esc` | Menghapus isi kolom pencarian | Di kolom pencarian suatu daftar |
| `g` lalu `o` | **Overview** | Halaman mana pun; tekan hurufnya dalam waktu sekitar satu detik |
| `g` lalu `p` / `t` / `f` / `s` | **Projects** / **Targets** / **Findings** / **Scans** | Sama |
| `g` lalu `x` | **False-positive rules** | Sama |
| `g` lalu `c` / `a` / `u` | **Organizations** / **Audit log** / **Users** | Sama |
| `g` lalu `n` / `i` | **Scan configuration** / **AI Console** | Sama |
| `g` lalu `l` / `m` | **Licensing & Offline** / **Notifications** | Sama |
| `g` lalu `d` | **Design system** | Sama |
| `↑` / `↓` | Menelusuri hasil | Menu perintah |
| `Home` / `End` | Hasil pertama / terakhir | Menu perintah |
| `Enter` | Membuka hasil yang disorot | Menu perintah |
| `Esc` | Menutup menu perintah | Menu perintah |

Pintasan `g` ke halaman yang tidak dapat dibuka oleh peran Anda tidak melakukan apa pun.

**Sumber:** `web/src/lib/useHotkeys.ts`, `web/src/lib/useSearchHotkey.ts`, `web/src/components/ui/SearchInput.tsx`, `web/src/features/audit/AuditPage.tsx`, `web/src/components/layout/CommandPalette.tsx`, `web/src/components/layout/ShortcutsDialog.tsx`, `web/src/lib/nav.ts`, `web/src/components/layout/AppShell.tsx`

## Lampiran B. Referensi tingkat keparahan dan status

Nilai ditulis sebagaimana disimpan (dari `api/app/enums.py` kecuali dinyatakan lain); label ditulis sebagaimana tampil di layar.

### B.1 Tingkat keparahan dan prioritas

| Tingkat keparahan | Skor CVSS 4.0 | Arti |
|---|---|---|
| `critical` (Critical) | 9.0–10.0 | Kompromi langsung atas sistem atau data dengan sedikit usaha |
| `high` (High) | 7.0–8.9 | Kelemahan yang dapat dieksploitasi dengan dampak signifikan |
| `medium` (Medium) | 4.0–6.9 | Kelemahan yang memerlukan kondisi tertentu atau rangkaian serangan untuk dieksploitasi |
| `low` (Low) | 0.1–3.9 | Celah penguatan keamanan dengan dampak terbatas bila berdiri sendiri |
| `info` (Info) | 0 | Tidak ada risiko langsung; observasi yang dicatat sebagai konteks |

| Prioritas | Arti | Diusulkan ketika |
|---|---|---|
| `p1` (P1) | Mendesak — perbaiki sekarang | Critical; atau High dengan keyakinan tinggi atau data confidential/restricted |
| `p2` (P2) | Tinggi — perbaiki pada siklus ini | High lainnya; Medium yang menyentuh data restricted |
| `p3` (P3) | Sedang — dijadwalkan | Medium lainnya; Low yang menyentuh data confidential/restricted |
| `p4` (P4) | Rendah — backlog | Low lainnya, dan Info |

Tingkat keyakinan (confidence) bernilai `low`, `medium`, atau `high`. Sensitivitas data suatu fungsi API bernilai `public`, `internal`, `confidential` (data pribadi atau data pengguna), atau `restricted` (kredensial, pembayaran, rahasia); sensitivitas data menentukan prioritas peninjauan, bukan tingkat keparahan.

**Sumber:** `api/app/enums.py` (`Severity`, `Priority`, `Confidence`, `DataSensitivity`), `api/app/reporting/i18n.py` (`def.critical` to `def.info`), `api/app/triage.py` (`propose_priority`), `web/src/lib/labels.ts` (`PRIORITY`, `DATA_SENSITIVITY`)

### B.2 Status pemindaian

| Nilai | Label | Arti |
|---|---|---|
| `awaiting_approval` | Awaiting approval | Telah direncanakan; menunggu seseorang menyetujui atau menolak |
| `approved` | Approved | Telah disetujui; akan segera dimulai |
| `queued` | Queued | Telah disetujui; menunggu slot kosong atau menunggu target bebas (OI-06) |
| `running` | Running | Sedang mengirim permintaan |
| `completed` | Completed | Rencana telah berjalan; dapat bersifat sebagian (detail menyebutkan apa yang kurang) |
| `failed` | Failed | Tidak ada jawaban dari target, login gagal, terjadi galat, atau eksekutor terputus |
| `cancelled` | Cancelled | Dihentikan oleh seseorang, atau otorisasi dicabut, atau jendela tertutup |
| `killed` | Killed | Dihentikan oleh kill switch |
| `rejected` | Rejected | Rencana ditolak pada saat persetujuan; tidak pernah berjalan |
| `blocked` | Blocked by gate | Ditolak ketika direncanakan, disetujui, atau akan dimulai: gerbang menolak, rencana tidak lagi menyatakan apa yang akan dijalankan, atau (saat akan dimulai) persetujuannya telah kedaluwarsa atau lisensi maupun izin destruktif tidak lagi mengizinkannya |
| `awaiting_triage` | Awaiting triage | Nilai lama; tidak lagi digunakan |

Profil: `quick`, `full`, `focus`. Intensitas: `passive`, `active`, `thorough`; nilai lama `safe` diperlakukan sebagai Active.

**Sumber:** `api/app/enums.py` (`ScanStatus`, `ScanProfile`, `ScanIntensity`), `web/src/lib/labels.ts` (`SCAN_STATUS`), `docs/scan-flow.md` (sections 1 and 6), `api/app/scanning/dispatch.py` (`WAITING`, `_start_refusal`, `_approval_too_old`), `api/app/routers/scans.py` (`approve_scan`)

### B.3 Status temuan

| Nilai | Label | Arti | Langkah berikutnya yang diizinkan |
|---|---|---|---|
| `open` | Open | Baru, belum ditriase | Confirmed, False positive, Risk accepted |
| `confirmed` | Confirmed | Seseorang telah mengonfirmasi bahwa temuan ini nyata | Assigned, Open, False positive, Risk accepted |
| `assigned` | Assigned | Ada orang yang bertanggung jawab | In progress, Confirmed, Risk accepted, False positive |
| `in_progress` | In progress | Sedang diperbaiki | Fix claimed, Assigned, Risk accepted |
| `fix_claimed` | Fix claimed | Orang yang memperbaiki menyatakan temuan sudah diperbaiki | Retesting, In progress |
| `retest` | Retesting | Sedang diuji ulang, secara otomatis atau manual | Closed, Reopened, In progress |
| `closed` | Closed | Terverifikasi sudah diperbaiki | Reopened |
| `reopened` | Reopened | Terlihat lagi setelah ditutup, atau uji ulang mereproduksinya | Assigned, In progress, Risk accepted, False positive |
| `risk_accepted` | Risk accepted | Diterima hingga suatu tanggal, dengan pemberi persetujuan tercatat | Open, Reopened |
| `false_positive` | False positive | Bukan masalah nyata | Open |
| `remediated` | Remediated | Nilai lama, diperlakukan seperti Closed | Reopened |

"Needs work" pada filter berarti Open, Confirmed, Assigned, In progress, Fix claimed, Retesting, dan Reopened. Posisi temuan terhadap eksekusi pemindaian terakhir (`LatestRun`): `reported`; `no_longer_observed` (ditandai **earlier scan** atau **earlier build**); `not_checked` (ditandai **not re-checked**).

**Sumber:** `api/app/enums.py` (`FindingStatus`, `LatestRun`), `api/app/triage.py` (`ALLOWED_TRANSITIONS`), `web/src/lib/labels.ts` (`FINDING_STATUS`, `UNRESOLVED_STATUSES`), `web/src/features/findings/FindingsTable.tsx`

### B.4 Proyek, target, dan verifikasi

| Jenis | Nilai | Label | Arti |
|---|---|---|---|
| Proyek | `draft` | Draft | Sedang disiapkan; belum ada yang dapat dipindai |
| Proyek | `active` | Active | Diaktifkan dengan RoE yang lengkap; pemindaian dapat dilakukan di dalam jendela |
| Proyek | `closed` | Closed | Asesmen telah selesai; hanya-baca |
| Target | `draft` | Draft | Belum ditandai siap (baru, atau verifikasinya dicabut) |
| Target | `ready` | Ready | Terverifikasi dan ditandai siap |
| Target | `retired` | Retired | Didefinisikan, tetapi tidak ada yang menetapkannya dalam versi ini (OI-05) |
| Verifikasi | `unverified` | Unverified | Belum ada bukti |
| Verifikasi | `pending` | Check failed | Pemeriksaan DNS atau well-known terakhir gagal |
| Verifikasi | `pending_review` | Awaiting review | Surat yang ditandatangani menunggu peninjau kedua |
| Verifikasi | `verified` | Verified | Kepemilikan telah terbukti |
| Verifikasi | `revoked` | Revoked | Verifikasi dicabut; buktikan kepemilikan kembali |

Metode verifikasi: `dns_txt` (DNS TXT), `well_known` (Well-known file), `signed_letter` (Signed letter). Tipe target: `web_app` (Web app), `api` (API), `host` (Host), `mobile_app` (Mobile app).

**Sumber:** `api/app/enums.py` (`ProjectStatus`, `TargetStatus`, `VerificationStatus`, `VerificationMethod`, `TargetType`), `web/src/lib/labels.ts`, `api/app/routers/targets.py`

### B.5 Laporan dan status lainnya

| Butir | Nilai (label) | Arti |
|---|---|---|
| Laporan | tidak ada yang disimpan | Laporan tidak pernah berubah setelah dibuat. Jenisnya (`executive`, `technical`, `tracker`, `delta`, `closure`), format, dan bahasanya ada di §9.1 |
| Kemutakhiran laporan | **Up to date**, **Outdated** | Dihitung: apakah temuan, atau status, tingkat keparahan, maupun prioritasnya, telah berubah sejak laporan dibuat |
| Usulan AI | `pending` (Pending), `applied` (Applied), `approved` (Approved), `rejected` (Rejected) | Menunggu keputusan; disetujui dan dituliskan; disetujui, bersifat saran tanpa ada yang diterapkan; ditolak |
| Entri katalog fungsi | `pending` (Pending), `approved` (Approved), `excluded` (Excluded) | Hanya fungsi yang disetujui yang menjadi ruang lingkup pemindaian Focus |
| Jadwal | **approved**, **awaiting approval**, **paused**, **disabled** | Persetujuan tetap ada atau tidak; dijeda oleh seseorang; dinonaktifkan dengan sendirinya (misalnya ketika jendela tertutup). Hasil terakhir: started, skipped, atau disabled |
| Token API | **Active**, **Expired**, **Revoked** | Dapat digunakan; melewati masa berlakunya; dicabut |
| Tahap analisis mendalam aplikasi | **waiting**, **done**, **failed**, **not run**, **not set up** | Keadaan MobSF, Decompile, dan AI code review untuk suatu build |

**Sumber:** `api/app/models.py` (`Report`, `ScanSchedule`, `ApkAnalysis`), `api/app/ai/types.py` (`ProposalStatus`), `api/app/enums.py` (`ReportKind`, `CatalogFunctionStatus`), `web/src/features/reports/ReportsPanel.tsx`, `web/src/features/targets/SchedulesPanel.tsx`, `web/src/features/account/ApiTokensPage.tsx`, `web/src/features/apk/ApkDeepAnalysis.tsx`

## Lampiran C. Matriks peran dan tugas

"Ya" berarti peran tersebut memiliki setiap izin yang diperiksa oleh rute server untuk tugas itu; "—" berarti server menolak peran tersebut. Tabel ini dibuat dari baris **Siapa yang dapat melakukan** dalam panduan ini dan diperiksa terhadap `api/app/rbac.py` (AC-UM-01). Pada kolom "Juga memerlukan": P = orang yang sudah masuk (token API ditolak); Std, Pro, Mob = tugas memerlukan fitur dari hak penggunaan (entitlement) Standard, Professional, atau Mobile (§1.4). Matriks izin lengkap ada di RS-AM §6.

| Tugas | Admin | Lead | Tester | Developer | Client viewer | Izin | Juga memerlukan |
|---|---|---|---|---|---|---|---|
| T-GS-01 Masuk dengan email kerja dan kata sandi | Ya | Ya | Ya | Ya | Ya | tidak ada |  |
| T-GS-02 Masuk dengan single sign-on | Ya | Ya | Ya | Ya | Ya | tidak ada | SSO dikonfigurasi |
| T-GS-03 Keluar | Ya | Ya | Ya | Ya | Ya | tidak ada |  |
| T-GS-04 Melihat hal yang memerlukan perhatian Anda | Ya | Ya | Ya | Ya | Ya | tidak ada |  |
| T-GS-05 Melompat ke halaman atau catatan dengan menu perintah | Ya | Ya | Ya | Ya | Ya | tidak ada |  |
| T-GS-06 Berpindah dengan keyboard | Ya | Ya | Ya | Ya | Ya | tidak ada |  |
| T-GS-07 Membagikan atau menandai daftar yang sudah difilter | Ya | Ya | Ya | Ya | Ya | tidak ada |  |
| T-PRJ-01 Membuka proyek baru | Ya | Ya | — | — | — | `projects:manage` |  |
| T-PRJ-02 Menemukan proyek dan memeriksa jendelanya | Ya | Ya | Ya | Ya | Ya | `projects:read` |  |
| T-PRJ-03 Menutup proyek di akhir asesmen | Ya | Ya | — | — | — | `projects:manage` |  |
| T-PRJ-04 Menghapus proyek | Ya | — | — | — | — | `projects:delete` | P |
| T-TGT-01 Menambahkan target ke proyek | Ya | Ya | — | — | — | `targets:manage` |  |
| T-TGT-02 Membuktikan kepemilikan dengan record DNS TXT | Ya | Ya | — | — | — | `targets:verify` |  |
| T-TGT-03 Membuktikan kepemilikan dengan berkas pada target | Ya | Ya | — | — | — | `targets:verify` |  |
| T-TGT-04 Membuktikan kepemilikan dengan surat yang ditandatangani | Ya | Ya | — | — | — | `targets:verify` |  |
| T-TGT-05 Mencakup beberapa target dengan satu surat yang ditandatangani | Ya | Ya | — | — | — | `targets:verify` |  |
| T-TGT-06 Menyetujui surat yang ditandatangani sebagai peninjau kedua | Ya | Ya | — | — | — | `targets:verify` | P; bukan pengunggah atau pendaftar salah satu target |
| T-TGT-07 Mengunggah RoE yang telah ditandatangani dan mencatat penanda tangannya | Ya | Ya | — | — | — | `projects:manage` |  |
| T-TGT-08 Mengaktifkan proyek | Ya | Ya | — | — | — | `projects:manage` |  |
| T-TGT-09 Menandai target terverifikasi sebagai siap | Ya | Ya | — | — | — | `targets:manage` |  |
| T-TGT-10 Memeriksa apakah target dapat dipindai | Ya | Ya | Ya | Ya | — | `targets:read` |  |
| T-TGT-11 Mencabut verifikasi target | Ya | Ya | — | — | — | `targets:verify` |  |
| T-TGT-12 Menghapus target | Ya | Ya | — | — | — | `targets:manage` |  |
| T-SCN-01 Memberikan login kepada pemindai untuk target yang terlindungi | Ya | Ya | — | — | — | `targets:manage` | Std; **Test login** juga `scans:run` |
| T-SCN-02 Menetapkan batas pemindaian untuk satu target | Ya | Ya | — | — | — | `targets:manage` |  |
| T-SCN-03 Merencanakan pemindaian target | Ya | Ya | Ya | — | — | `scans:run` | Nuclei, ZAP: Std; Focus: Pro |
| T-SCN-04 Memulai rencana dari preset | Ya | Ya | Ya | — | — | `scans:run` |  |
| T-SCN-05 Menyetujui atau menolak rencana pemindaian | Ya | Ya | Ya | — | — | `scans:run` | P; kebijakan persetujuan |
| T-SCN-06 Membangun dan menyetujui katalog fungsi | Ya | Ya | Ya | — | — | `scans:run` | Pro; menyetujui: P |
| T-SCN-07 Memantau pemindaian dan membaca hasilnya | Ya | Ya | Ya | Ya | — | `targets:read` | strip pemantauan: `scans:run` |
| T-SCN-08 Menghentikan satu pemindaian | Ya | Ya | Ya | — | — | `scans:run` |  |
| T-SCN-09 Menghentikan semua pemindaian dengan kill switch, dan melanjutkannya | Ya | Ya | Ya | — | — | `scans:run` | melanjutkan: P |
| T-SCN-10 Membandingkan dua pemindaian suatu target | Ya | Ya | Ya | Ya | — | `targets:read` |  |
| T-SCN-11 Membuat jadwal | Ya | Ya | Ya | — | — | `scans:run` | Std |
| T-SCN-12 Menyetujui, menjalankan, menjeda, atau menghapus jadwal | Ya | Ya | Ya | — | — | `scans:run` | Std; menyetujui, menjalankan sekarang: P; kebijakan persetujuan |
| T-SCN-13 Mengotorisasi pengujian destruktif pada proyek | Ya | Ya | — | — | — | `projects:manage` | Std; P |
| T-SCN-14 Menyertakan pemeriksaan destruktif dalam pemindaian | Ya | Ya | Ya | — | — | `scans:run` | Std; izin proyek (T-SCN-13) |
| T-SCN-15 Membaca konfigurasi pemindaian | Ya | Ya | Ya | — | — | `scans:run` |  |
| T-FND-01 Menemukan, memfilter, dan mengekspor temuan | Ya | Ya | Ya | Ya | Ya | `findings:read` |  |
| T-FND-02 Mengonfirmasi atau mengoreksi tingkat keparahan temuan | Ya | Ya | — | Ya | — | `findings:triage` |  |
| T-FND-03 Mengatur prioritas dan penanggung jawab temuan | Ya | Ya | — | Ya | — | `findings:triage` |  |
| T-FND-04 Membawa temuan melalui remediasi | Ya | Ya | — | Ya | — | `findings:triage` |  |
| T-FND-05 Menolak positif palsu, dan mengingatnya | Ya | Ya | — | Ya | — | `findings:triage` |  |
| T-FND-06 Meninjau dan mengubah aturan positif palsu | Ya | Ya | — | Ya | — | `findings:triage` |  |
| T-FND-07 Menerima risiko hingga suatu tanggal | Ya | Ya | — | Ya | — | `findings:triage` | P |
| T-FND-08 Menguji ulang perbaikan | Ya | Ya | Ya | — | — | `scans:run` |  |
| T-FND-09 Mencatat temuan manual | Ya | Ya | Ya | — | — | `findings:write` |  |
| T-FND-10 Menghubungkan proyek ke Jira atau GitHub Issues | Ya | Ya | — | — | — | `projects:manage` | Pro |
| T-FND-11 Mengajukan temuan sebagai isu dan memantau statusnya | Ya | Ya | — | Ya | — | `findings:triage` | Pro |
| T-FND-12 Membaca dan membagikan remediasi suatu temuan | Ya | Ya | Ya | Ya | Ya | `findings:read` | menyimpan tumpukan teknologi: `targets:manage` |
| T-APK-01 Menambahkan aplikasi seluler ke proyek | Ya | Ya | — | — | — | `targets:manage`, `scans:run` | Mob |
| T-APK-02 Menganalisis build baru suatu aplikasi | Ya | Ya | Ya | — | — | `scans:run` | Mob |
| T-APK-03 Membaca analisis aplikasi | Ya | Ya | Ya | Ya | — | `targets:read` |  |
| T-APK-04 Meminta tinjauan AI atas kode suatu build | Ya | Ya | Ya | Ya | — | `ai:propose` |  |
| T-APK-05 Mengirim jalur yang disebutkan aplikasi ke katalog target | Ya | Ya | Ya | — | — | `scans:run` | Pro |
| T-AI-01 Meminta usulan dari agen | Ya | Ya | Ya | Ya | — | `ai:propose` |  |
| T-AI-02 Meminta usulan untuk seluruh proyek | Ya | Ya | Ya | Ya | — | `ai:propose` |  |
| T-AI-03 Mengusulkan pemetaan kepatuhan dari suatu temuan | Ya | Ya | Ya | Ya | — | `ai:propose` |  |
| T-AI-04 Menyetujui usulan | Ya | Ya | — | — | — | `ai:approve` | P; serta izin untuk perubahannya |
| T-AI-05 Menolak usulan | Ya | Ya | — | — | — | `ai:approve` | P |
| T-AI-06 Mempromosikan panduan remediasi yang disetujui ke pustaka | Ya | — | — | — | — | `system:manage` | P |
| T-AI-07 Mengekspor catatan pengawasan AI | Ya | Ya | — | — | — | `ai:propose`, `audit:read` |  |
| T-RPT-01 Membuat laporan | Ya | Ya | Ya | — | — | `reports:generate` |  |
| T-RPT-02 Membuat laporan delta terhadap laporan sebelumnya | Ya | Ya | Ya | — | — | `reports:generate` |  |
| T-RPT-03 Mengunduh laporan | Ya | Ya | Ya | Ya | Ya | `reports:read` |  |
| T-RPT-04 Membuat ulang laporan yang usang | Ya | Ya | Ya | — | — | `reports:generate` |  |
| T-RPT-05 Mengunduh RoE atau surat otorisasi | Ya | Ya | Ya | Ya | Ya | `projects:read` |  |
| T-CV-01 Meninjau proyek dan laporan organisasi Anda | Ya | Ya | Ya | Ya | Ya | `projects:read`, `reports:read` |  |
| T-CV-02 Meninjau temuan dan cara perbaikannya | Ya | Ya | Ya | Ya | Ya | `findings:read` |  |
| T-ACC-01 Mengganti kata sandi Anda | Ya | Ya | Ya | Ya | Ya | tidak ada | P; akun dengan kata sandi |
| T-ACC-02 Membuat token API | Ya | Ya | Ya | Ya | Ya | tidak ada | Std; P |
| T-ACC-03 Mencabut token API | Ya | Ya | Ya | Ya | Ya | tidak ada | Admin: juga token pengguna lain |
| T-ACC-04 Memilih tema terang, gelap, atau mengikuti sistem | Ya | Ya | Ya | Ya | Ya | tidak ada |  |

**Sumber:** `api/app/rbac.py` (`ROLE_PERMISSIONS`), `api/app/deps.py` (`require`, `require_human`), `api/app/entitlements.py` (`require_feature`, `plan_features`), `api/app/routers/` (route dependencies)

## Lampiran D. Glosarium

| Istilah | Arti |
|---|---|
| Dapat ditindaklanjuti (actionable) | Target yang lolos gerbang otorisasi: terverifikasi, siap, berada dalam proyek aktif dengan RoE yang ditandatangani, dan di dalam jendela |
| Token API | Kunci pribadi (`rs_…`) yang memungkinkan skrip bertindak atas nama Anda; token tidak pernah dapat menyetujui atau memberikan izin |
| Kebijakan persetujuan | Siapa yang boleh menyetujui rencana pemindaian: **Anyone**, **Second person for destructive**, atau **Always a second person** (ditetapkan oleh Admin) |
| Gerbang otorisasi | Pemeriksaan yang harus dilewati setiap tindakan yang mengirim lalu lintas (§4.1) |
| Jendela otorisasi | Periode yang disepakati untuk menguji target-target suatu proyek |
| Client viewer | Peran hanya-baca yang terikat pada satu organisasi klien |
| Cakupan (coverage) | Per pemeriksaan, apa yang dikirim dan ditemukan pemindaian, dan apakah pemeriksaan tersebut selesai |
| CVSS 4.0 | Sistem penilaian tingkat keparahan temuan; mesin mengusulkan vektor, seseorang mengonfirmasinya |
| Pengujian destruktif | Pengujian yang mengubah keadaan; memerlukan izin proyek dan opt-in per pemindaian (§5.9) |
| Edisi | Kumpulan fitur berlisensi: Community, Standard, Professional, atau Enterprise |
| Proxy keluar (egress proxy) | Komponen yang membatasi lalu lintas pemindaian mesin eksternal pada ruang lingkup target; klien pemindaian milik pemeriksaan bawaan menerapkan aturan yang sama (§5.2) |
| Temuan | Satu kelemahan pada satu target, dengan tingkat keparahan, prioritas, dan status |
| Pemindaian Focus | Pemindaian yang dibatasi pada fungsi-fungsi yang disetujui dalam katalog fungsi suatu target |
| Aturan empat mata (four-eyes) | Tindakan yang harus disetujui oleh orang kedua yang independen |
| Katalog fungsi | Fungsi-fungsi API suatu target yang diurai dari spesifikasi; fungsi yang disetujui menjadi ruang lingkup pemindaian Focus |
| Kill switch (penghenti darurat) | Kontrol yang menghentikan semua pemindaian sekaligus |
| Organisasi | Klien yang Anda ases; setiap proyek dimiliki oleh satu organisasi |
| Verifikasi kepemilikan | Bukti melalui DNS TXT, berkas well-known, atau surat yang ditandatangani bahwa pemilik telah mengotorisasi pengujian |
| Rencana | Apa yang akan dilakukan suatu pemindaian (pemeriksaan, laju, estimasi), yang dibuat sebelum apa pun dikirim dan disetujui oleh seseorang |
| Preset | Resep pemindaian tersimpan yang ditetapkan Admin, untuk mengisi rencana |
| Proyek | Satu asesmen dengan ruang lingkup tertentu untuk satu organisasi, di bawah RoE yang ditandatangani |
| Usulan | Saran dari agen AI; usulan tidak mengubah apa pun sampai seseorang menyetujuinya |
| Uji ulang | Menjalankan ulang hanya pemeriksaan di balik suatu temuan untuk memverifikasi perbaikan |
| Rules of Engagement (RoE) | Aturan pelaksanaan pengujian: perjanjian bertanda tangan dengan klien tentang ruang lingkup, jendela, dan tingkat kekritisan |
| Ruang lingkup pengujian (scope) | Apa yang boleh dijangkau pemindaian: host target, port-nya, serta port 80 dan 443 |
| Persetujuan tetap (standing approval) | Persetujuan seseorang yang dicatat pada suatu jadwal, yang menjadi dasar dimulainya setiap eksekusi jadwal tersebut |
| Aturan supresi | Aturan positif palsu yang menandai temuan yang cocok sebagai positif palsu |
| Target | Satu aset dalam ruang lingkup: aplikasi web, API, host, atau aplikasi seluler |

**Sumber:** `README.md`, `api/app/enums.py`, `api/app/gate.py`, `api/app/suppressions.py`, `web/src/lib/labels.ts`

## Lampiran E. Butir terbuka

| ID | Jenis | Deskripsi | Sumber | Tindakan yang disarankan |
|---|---|---|---|---|
| OI-01 | Diskrepansi | README (Design language) menyatakan bahwa pencarian, pengurutan, dan filter di Projects, Targets, Findings, dan Scans tersimpan di URL. Kode menyimpan pencarian dan filter (serta temuan yang terbuka dan ukuran halaman) di URL, tetapi urutan sortir hanya di state halaman. | `README.md`, `web/src/lib/useSort.ts`, `web/src/features/findings/FindingsPage.tsx` | Perbaiki README, atau pindahkan urutan sortir ke URL |
| OI-02 | Kesenjangan | Otorisasi proyek atas alamat privat, loopback, link-local, dan alamat yang dicadangkan serta alamat metadata cloud (`allow_private_ips`, `allow_metadata_ip`) hanya dapat diatur melalui API (`PATCH /api/projects/{id}`). Aplikasi web memperingatkan bahwa target semacam itu diblokir, tetapi tidak menyediakan kontrolnya. | `api/app/routers/projects.py` (`update_project`), `api/app/routers/targets.py` (`_address_warning`), `web/src/features/targets/AddTargetsDialog.tsx` | Tambahkan kontrol untuk Lead, atau dokumentasikan prosedur API di RS-AM |
| OI-03 | Kesenjangan | Nama, deskripsi, PIC, tingkat kekritisan, dan jendela proyek, serta label dan tipe target, tidak dapat diubah di aplikasi web setelah dibuat; API menerima perubahan tersebut. | `api/app/routers/projects.py` (`update_project`), `api/app/routers/targets.py` (`update_target`), `web/src/features/projects/ProjectDetailPage.tsx` | Tambahkan dialog pengeditan, atau konfirmasikan bahwa pembatasan ini memang disengaja |
| OI-04 | Kesenjangan | Keempat kelas pengujian destruktif masih berupa stub dalam build ini: pemindaian destruktif tidak mengirim apa pun untuk kelas-kelas tersebut, meskipun UI menawarkan opt-in. Catatan rencana menyatakan hal ini. | `api/app/scanning/destructive.py`, `api/app/scanning/planner.py`, `web/src/features/scans/RunScanDialog.tsx` | Implementasikan per penerapan sesuai yang diizinkan RoE, atau beri label pada sakelar di UI |
| OI-05 | Diskrepansi | Status target `retired` didefinisikan dan diberi label "Retired", tetapi tidak ada rute atau layar yang menetapkannya. | `api/app/enums.py` (`TargetStatus`), `web/src/lib/labels.ts` (`TARGET_STATUS`) | Implementasikan penghentian (retire) target, atau hapus nilai tersebut |
| OI-06 | Diskrepansi | `ScanStatus.QUEUED` diberi komentar "retained for back-compat", tetapi dispatcher menggunakannya sebagai status antrean yang aktif. | `api/app/enums.py`, `api/app/scanning/dispatch.py` (`WAITING`) | Perbaiki komentarnya |
| OI-07 | Kesenjangan | Tidak ada pengaturan notifikasi pribadi: notifikasi hanya dikirim ke kanal yang dikonfigurasi Admin. | `api/app/notify.py`, `api/app/routers/notifications.py` | Keputusan produk mengenai notifikasi per pengguna |
| OI-08 | Pertanyaan | Peran Developer memiliki `findings:triage`, sehingga Developer dapat menerima risiko atas temuan dan membuat aturan positif palsu tingkat organisasi. Konfirmasikan bahwa hal ini sesuai dengan pemisahan tugas yang dimaksud. | `api/app/rbac.py`, `api/app/routers/findings.py` (`risk_accept`), `api/app/routers/suppressions.py` | Keputusan pemilik |
| OI-09 | Diskrepansi | README menyatakan bahwa `/` memfokuskan pencarian pada daftar mana pun; kotak pencarian panel **Findings** di halaman target tidak dapat dijangkau dengan `/` (kotak itu tidak menggunakan kolom pencarian bersama). | `README.md`, `web/src/features/findings/FindingsPanel.tsx`, `web/src/components/ui/SearchInput.tsx` | Gunakan `SearchInput` di sana, atau persempit pernyataan README |
| OI-10 | Kesenjangan | Setelah surat disetujui, aplikasi web tidak lagi menautkannya; surat hanya dapat diambil dengan ID dokumennya melalui API. | `web/src/features/targets/TargetVerificationPanel.tsx`, `api/app/routers/documents.py` | Tambahkan tautan ke surat target yang terverifikasi |
| OI-11 | Kesenjangan | Agen Spec (usulan untuk fungsi katalog yang tertunda dari suatu dokumen spesifikasi) hanya dapat diminta melalui API (`POST /api/ai/proposals` dengan agen `spec`). Dialog **Propose with AI** di aplikasi web hanya mencantumkan agen untuk temuan, target, dan proyek, dan tidak ada layar lain yang meminta usulan Spec. | `web/src/features/ai/AiConsolePage.tsx` (`NewProposalButton`), `api/app/ai/agents/spec.py`, `api/app/routers/ai.py` (`create_proposal`) | Tambahkan kontrol (misalnya di dialog katalog fungsi), atau nyatakan bahwa agen Spec ditujukan untuk penggunaan melalui API |


**Sumber:** `README.md` (Design language), `api/app/routers/projects.py`, `api/app/routers/targets.py`, `api/app/scanning/destructive.py`, `api/app/enums.py`, `api/app/notify.py`, `api/app/rbac.py`, `web/src/features/findings/FindingsPanel.tsx`, `web/src/features/targets/TargetVerificationPanel.tsx`, `web/src/features/ai/AiConsolePage.tsx`, `api/app/ai/agents/spec.py`

## Lampiran F. Catatan verifikasi

### F.1 Verifikasi dokumen (desk verification) yang telah dilakukan

| Tanggal | Metode | Ruang lingkup | Hasil |
|---|---|---|---|
| 2026-11-15 | Pemeriksaan setiap pernyataan terhadap kode sumber pada commit `814d332`: komponen UI web dan pengaman rute (route guard), router API beserta dependensi izin dan lisensinya, `rbac.py`, `enums.py`, `gate.py`, `docs/scan-flow.md` | Seluruh dokumen | Selesai; pengecualian tercantum di Lampiran E |
| 2026-11-15 | Skrip (Python `ast`): mengurai `ROLE_PERMISSIONS` dari `api/app/rbac.py`; untuk setiap tugas, peran yang memiliki setiap izin yang disebutkan pada baris **Siapa yang dapat melakukan** harus sama dengan peran yang disebutkannya; Lampiran C dibuat dari data yang sama | 73 tugas | 73 cocok, 0 ketidakcocokan |
| 2026-11-15 | Skrip: mengekstrak setiap rentang `**…**` kecuali nama kolom milik panduan itu sendiri (seperti "Result:"); mencari masing-masing sebagai substring dari `web/src/**/*.ts` dan `*.tsx` (tanpa berkas uji, entitas HTML didekode); putaran kedua dengan komentar kode dihapus dan label dibatasi oleh tanda kutip, tag, atau spasi | 1.286 rentang tebal: 473 adalah nama kolom milik panduan, 813 lainnya adalah 464 label UI yang berbeda | Putaran pertama: 5 tidak ditemukan dan 1 hanya ditemukan di dalam teks lain; tidak satu pun dari keenamnya merupakan label UI (rujukan ke nama kolom, nama area tata letak, satu kata yang ditekankan), sehingga formatnya diubah. Akhir: 464 dari 464 ditemukan |
| 2026-11-15 | Skrip: mengumpulkan konstanta string API dan bagian literal f-string dengan Python `ast` (sehingga string yang digabung secara implisit dihitung sebagai satu) ditambah teks `web/src`; memeriksa setiap string berkutip ganda di bab 1 sampai 12; kutipan dengan `<placeholders>` lolos jika setiap bagian literalnya ditemukan | Bab 12: 106 string berkutip. Bab 1 sampai 12: 236 | Putaran pertama: 2 tidak ditemukan di bab 12 dan 32 di seluruh teks (pesan lisensi dan label terhitung yang dikutip dengan nilai contoh; label diagram, yang merupakan kode dan kini dikecualikan). Kutipan ditulis ulang dengan placeholder. Akhir: 106 dari 106 dan 236 dari 236 ditemukan (198 persis, 38 melalui bagian literal) |
| 2026-11-15 | Skrip: setiap jalur di baris **Sumber** ada, dan setiap fungsi atau kelas yang disebutkan dalam kurung terdapat di berkasnya; ID tugas, `TS-NN`, dan `OI-NN` berurutan dan unik, setiap rujukan dapat ditelusuri; Daftar isi sesuai dengan judul tingkat teratas; setiap tugas memuat siapa, prasyarat, langkah, hasil, dan sumber | Seluruh dokumen | Lulus |
| 2026-11-15 | Tinjauan perubahan (delta) untuk commit `4a246de` (menonaktifkan akun mencabut token API-nya) dan `8dd5ece` (mengaktifkan akun mencabut token yang masih dimilikinya dari sebelumnya): `git diff 814d332 8dd5ece -- api web deploy` dibaca (diff tersebut mengubah `api/app/api_tokens.py`, `api/app/routers/users.py`, `api/tests/test_api_tokens.py`, dan `web/src/features/users/UsersPage.tsx`, dan tidak mengubah berkas lain di bawah `api`, `web`, atau `deploy`); setiap bagian tentang akun yang dinonaktifkan, sesi, dan token API diperiksa terhadap `update_user`, `revoke_all`, `authenticate`, serta uji `test_disabling_a_user_revokes_their_tokens_and_enabling_them_does_not_bring_them_back` dan `test_enabling_an_account_disabled_before_tokens_were_revoked_revokes_them_then`; `python3 tools/docs/check_docs.py --doc UM` dijalankan | Lembar kendali, §1.4, §2.1, §11.2, TS-24 | Selesai; build yang didokumentasikan dipindahkan ke `8dd5ece`; setiap pemeriksaan lulus, tanpa peringatan; tidak ada butir terbuka yang ditambahkan |

**Sumber:** `api/app/rbac.py`, `api/app/routers/`, `api/app/`, `web/src/`, dokumen ini

### F.2 Kriteria penerimaan untuk dokumen ini

| ID | Kriteria | Metode | Status | Bukti |
|---|---|---|---|---|
| AC-UM-01 | Setiap pernyataan peran sesuai dengan `api/app/rbac.py` | Pemeriksaan dengan skrip (F.1, baris kedua) ditambah pemeriksaan dokumen atas izin setiap tugas terhadap rute yang melayaninya | Lulus | 73 dari 73 tugas cocok; Lampiran C dibuat dari data yang sama. Pemeriksaan ulang independen (F.3): 73 dari 73 cocok dengan `rbac.py`, izin setiap tugas sama dengan pemeriksaan pada rute API yang dipanggilnya (188 rute diurai), 73 dari 73 baris Lampiran C konsisten |
| AC-UM-02 | Setiap label UI bercetak tebal ada di `web/src` pada build yang didokumentasikan | Skrip mengekstrak label tebal dan mencarinya di `web/src` (F.1, baris ketiga) | Lulus | 464 label berbeda diperiksa, 464 ditemukan, 0 hilang setelah enam perbaikan format. Pemeriksaan ulang independen (F.3): `tools/docs/check_docs.py` menemukan 459 dari 459; setiap label juga ditemukan sebagai teks UI (literal string atau teks JSX), 738 penggunaan label diperiksa terhadap berkas yang dirujuk setiap bagian |
| AC-UM-03 | Setiap pesan galat yang dikutip ada di kode sumber | Pemeriksaan dengan skrip (F.1, baris keempat) | Lulus | Bab 12: 106 dari 106; bab 1 sampai 12: 236 dari 236. Pemeriksaan ulang independen (F.3): 238 dari 238 (233 ditemukan oleh skrip di string produk dengan komentar kode dikecualikan, 5 label terhitung diperiksa secara manual) |
| AC-UM-04 | Setiap tugas menyebutkan siapa yang dapat melakukannya, prasyarat, langkah, dan hasil | Pemeriksaan dokumen; skrip memastikan setiap dari 73 tugas memiliki **Siapa yang dapat melakukan**, **Sebelum memulai**, langkah bernomor, **Hasil**, dan **Sumber** | Lulus | 73 dari 73 tugas lengkap. Pemeriksaan ulang independen (F.3): 73 dari 73 |
| AC-UM-05 | Kegunaan: 3 sampai 5 pengguna yang representatif untuk setiap peran menyelesaikan sekitar 10 tugas teratas hanya dengan panduan ini; target sekurang-kurangnya 90% selesai tanpa bantuan | Uji termoderasi di instalasi staging dengan data awal berupa proyek, target, dan temuan; satu sesi per peserta; catat penyelesaian, bantuan, dan waktu per tugas. Kandidat tugas: T-GS-01, T-GS-04, T-PRJ-01, T-TGT-01, T-TGT-02, T-SCN-03, T-SCN-05, T-SCN-07, T-FND-04, T-RPT-01 (Lead dan Tester); T-FND-02, T-FND-04, T-FND-11 (Developer); T-CV-01, T-CV-02, T-RPT-03 (Client viewer) | Tertunda | Belum dilakukan: memerlukan lingkungan langsung dan pengguna nyata |

**Sumber:** brief untuk RS-UM (kriteria penerimaan AC-UM-01 sampai AC-UM-05), F.1

### F.3 Tinjauan independen

| Tanggal | Peninjau | Ruang lingkup | Hasil |
|---|---|---|---|
| 2026-11-15 | Tinjauan independen berbantuan AI (Claude Code) | Terhadap commit `814d332` (kode tidak berubah sejak itu): setiap baris tabel referensi (236), setiap label UI bercetak tebal (459 berbeda), setiap pesan yang dikutip (238), 2 panggilan API yang disebutkan, setiap jalur Sumber (407) dan simbol yang disebutkan (270); pernyataan izin ke-73 tugas terhadap pemeriksaan pada 188 rute API; urutan langkah ke-73 tugas terhadap komponen webnya; 25 entri pemecahan masalah; 80 klaim naratif di semua bab (pengaman, batas, nilai bawaan, pintasan keyboard); rujukan RS-AM disederhanakan menjadi bagian tingkat teratas | 1.186 klaim diperiksa, 47 dikoreksi (29 koreksi isi, 18 rujukan RS-AM), 1 butir terbuka ditambahkan (OI-11) |
