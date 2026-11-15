## 7. Desain keamanan

Bagian ini menjelaskan cara RiftScope melindungi asetnya, serta di mana setiap perlindungan diimplementasikan dan diuji. Bagian ini mendefinisikan kontrol keamanan `SEC-01` sampai `SEC-40` (register di §7.8). Perilaku yang menjadi sasaran kontrol tersebut dijelaskan di §4: proses masuk di §4.1, otorisasi target di §4.2, siklus hidup pemindaian di §4.3, proxy keluar (egress proxy) di §4.4, bantuan AI di §4.6, definisi di §4.8, dan lisensi di §4.9. Matriks peran dan izin (permission) yang lengkap ada di RS-AM §6 ([RS-AM](../admin-manual/ADMIN-MANUAL.en.md)); bagian ini hanya menjelaskan modelnya dan titik penegakannya. Pengaturan disebut namanya di sini; referensi lengkapnya ada di RS-AM §5.2.

Modul backend disebut berdasarkan path modul Python-nya di bawah `api/app/` (misalnya `app.scanning.egress_proxy`). Kontainer memakai identifier tetap `C-01 db`, `C-02 api`, `C-03 worker`, `C-04 mobsf`, dan `C-05 web`. *Eksekutor pemindaian* adalah proses yang menjalankan pemindaian: `C-03 worker` bila `RS_SCAN_WORKER=external` (`compose.yaml` root), selain itu `C-02 api` (`RS_SCAN_WORKER=embedded`, nilai bawaan yang dipertahankan oleh berkas compose offline dan Coolify).

### 7.1 Ringkasan model ancaman

Model ancaman di bawah ini adalah ringkasan tingkat desain yang disusun dari kode pada commit `814d332`. Model ini mengikuti STRIDE: Spoofing (pemalsuan identitas), Tampering (perusakan data), Repudiation (penyangkalan), Information disclosure (pengungkapan informasi), Denial of service (penolakan layanan), dan Elevation of privilege (peningkatan hak akses). Label `B1` sampai `B7` menamai batas kepercayaan di dalam bagian ini saja; label tersebut bukan identifier yang berlaku di seluruh dokumen.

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
| Spoofing | Token API curian dipakai sebagai pemiliknya | Kredensial pengguna | `SEC-10`, `SEC-11` | Token adalah rahasia bearer yang berlaku sampai dicabut atau kedaluwarsa (paling lama 365 hari). Mengaktifkan kembali seorang pengguna membuat token yang belum dicabut berlaku lagi (`OI-20`) |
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
