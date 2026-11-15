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
- **Penggunaan.** Token yang disodorkan dengan panjang lebih dari 200 karakter ditolak. Permintaan yang menyodorkan token dinilai hanya berdasarkan token itu: token yang tidak sah tetap ditolak walaupun ada cookie sesi yang valid. Token bertindak dengan peran pengguna saat ini. Token baca-saja hanya boleh membuat permintaan `GET`, `HEAD`, dan `OPTIONS` (selain itu `403`). Penggunaan terakhir dicatat paling sering sekali per menit.
- Hal yang tidak boleh dilakukan token dijelaskan di §7.3.4.

#### 7.2.6 Pemeriksaan saat mulai untuk kunci penandatanganan

`create_app` menolak untuk mulai bila `Settings.secret_key_problem` melaporkan masalah. Kunci yang diawali `change-me` ditolak di semua lingkungan. Di luar pengembangan, kunci tidak boleh diawali `dev-` dan panjangnya minimal 32 karakter. Pengembangan berarti `RS_ENV` bernilai salah satu dari `development`, `dev`, `local`, `test`, `testing`, atau `ci`; nilai lain mana pun mendapat pemeriksaan produksi. Worker menerapkan pemeriksaan yang sama sebelum mulai (`app.worker.main`). `compose.yaml` root memakai `development` sebagai nilai bawaan `RS_ENV`; berkas compose offline dan Coolify mengatur `production` (`LIM-24`).

**Sumber:** `api/app/security.py` (`hash_password`, `verify_password`, `create_session_token`, `decode_session_token`), `api/app/sessions.py` (`issue_session`), `api/app/deps.py` (`get_current_user`), `api/app/routers/auth.py` (`login`, `logout`, `change_password`, `_record_failed_login`), `api/app/routers/oidc.py` (`_oauth`, `resolve_sso_user`, `oidc_callback`), `api/app/main.py` (`csrf_and_headers`, `SessionMiddleware`), `api/app/api_tokens.py`, `api/app/config.py` (`Settings`, `secret_key_problem`), `api/app/schemas.py` (`LoginIn`, `PasswordChangeIn`, `UserCreateIn`), `api/app/seed.py`, `api/app/worker.py`, `api/uv.lock`, `web/src/lib/api.ts`, `compose.yaml`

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

**Sumber:** `api/app/rbac.py` (`ROLE_PERMISSIONS`), `api/app/deps.py` (`require`, `require_human`, `HumanOnly`), `api/app/routers/ai.py`, `api/app/routers/uploads.py`, `api/app/serializers.py` (`me_out`), `api/app/entitlements.py` (`require_feature`), `api/app/scoping.py`, `api/app/gate.py`, `api/app/models.py` (`Project`, `Target` constraints), `api/app/verification.py`, `api/app/routers/scans.py` (`approve_scan`), `api/app/routers/projects.py` (`authorize_destructive`), `api/app/routers/system.py` (`engage_kill_switch`, `resume_scanning`), `api/app/scanning/dispatch.py` (`_start_refusal`, `enforce_gate`), `api/app/scanning/settings.py` (`needs_second_approver`), `api/tests/test_api_tokens.py` (`HUMAN_ONLY`), `docs/review-2026-11-12.md` (§2), `web/src/routes/ProtectedRoute.tsx`, `web/src/lib/nav.ts`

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

**Sumber:** `api/app/security.py`, `api/app/main.py`, `api/app/crypto.py`, `api/app/target_auth.py`, `api/app/api_tokens.py`, `api/app/offline/signing.py`, `api/app/offline/trust.py`, `api/app/offline/license.py` (`verify`), `api/app/offline/licensekey.py`, `api/app/offline/bundle.py`, `api/app/offline/packages.py`, `api/app/offline/service.py` (`clock_high_water`), `api/app/offline/online.py`, `api/app/notify.py` (`sign`, SMTP sender), `api/app/verification.py` (`new_token`), `api/app/config.py` (`DEV_VENDOR_PUBLIC_KEY`), `api/app/scanning/transport.py`, `api/vendor-keys/README.md`, `deploy/README.md` (Which key is trusted, Keys in a KMS/HSM), `docs/licensing.md` (§8)

### 7.6 Pencatatan audit

#### 7.6.1 Peristiwa

`app.audit.record` menambahkan satu entri untuk setiap tindakan yang relevan bagi keamanan, dalam transaksi basis data yang sama dengan perubahan yang dicatatnya, sehingga keduanya di-commit bersama atau tidak sama sekali. Sebanyak 121 titik pemanggilan pada commit `814d332` menulis aksi berikut (dikelompokkan menurut prefiks; `{a,b}` menyingkat alternatif).

| Area | Aksi |
|---|---|
| Proses masuk | `auth.login` (detail: metode `password` atau `sso`), `auth.login_failed`, `auth.lockout`, `auth.logout` |
| Pengguna dan akses | `user.create`, `user.delete`, `user.role_change`, `user.organization_change`, `user.activate`, `user.deactivate`, `user.password_change`, `user.sso_link`, `api_token.create`, `api_token.revoke`, `organization.{create,update}` |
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

**Sumber:** `compose.yaml`, `docker-compose.override.yml`, `deploy/docker-compose.offline.yml`, `deploy/docker-compose.coolify.yml`, `deploy/nginx.conf`, `web/nginx.conf`, `deploy/README.md` (Network posture, APK deep analysis), `api/app/scanning/policy.py` (`METADATA_IPS`, `evaluate`, `scope_ports`), `api/app/scanning/runner.py` (`build_context`), `api/app/scanning/transport.py`, `api/app/scanning/egress_proxy.py`, `api/app/scanning/proxy_thread.py`, `api/app/routers/projects.py`, `api/app/routers/findings.py` (retest thread), `api/app/routers/trackers.py`, `api/app/offline/agent.py`, `api/app/offline/online.py`, `api/app/ai/providers/__init__.py`, `api/app/main.py`

### 7.8 Register kontrol keamanan

Setiap kontrol menyebut kode yang mengimplementasikannya dan pengujian otomatis yang menjalankannya. Rujukan pengujian ditulis `file::function` di bawah `api/tests/` kecuali dinyatakan lain; setiap nama telah diperiksa terhadap berkas pengujian pada commit `814d332`. Kontrol yang pengujiannya memiliki celah juga dicatat di Lampiran C.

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
| SEC-10 | Penerbitan, penyimpanan, dan batas token API | Pencurian token dari basis data; akses otomasi yang terlalu luas atau terlalu lama | Token acak 256 bit yang ditampilkan sekali, disimpan sebagai SHA-256; kedaluwarsa bawaan 90 hari dan maksimum 365 hari; 25 token aktif per pengguna; token baca-saja ditegakkan menurut metode HTTP; peran saat ini; pengguna nonaktif ditolak | `api/app/api_tokens.py`; `api/app/routers/api_tokens.py` | `test_api_tokens.py::test_token_is_shown_once_and_stored_only_as_a_hash`, `::test_expiry_bounds`, `::test_read_only_token_can_only_read`, `::test_invalid_revoked_expired_tokens_and_deactivated_users`, `::test_token_follows_the_users_current_role`, `::test_admin_lists_and_revokes_any_token_others_cannot`. Token berlaku lagi saat pengguna diaktifkan kembali (`OI-20`) |
| SEC-11 | Persetujuan dan pemberian izin khusus manusia | Otomasi atau token bocor yang menyetujui pemindaian, surat, usulan, risiko, atau pengujian destruktif | `require_human` pada 19 rute; tindakan melalui token ditandai `via_token` di log audit | `api/app/deps.py` (`require_human`, `HumanOnly`); `api/app/audit.py` (`record`) | `test_api_tokens.py::test_human_only_routes_are_exactly_the_approval_and_grant_routes`, `::test_a_token_is_refused_on_every_human_only_route`, `::test_a_token_can_plan_a_scan_but_not_approve_it`, `::test_audit_entries_from_a_session_carry_no_token_note` |
| SEC-12 | Gerbang otorisasi | Bertindak terhadap target tanpa kepemilikan terverifikasi, proyek aktif, RoE bertanda tangan, atau jendela yang terbuka | `gate.evaluate_target`, ditanyakan saat perencanaan, persetujuan, mulai, setiap polling eksekutor, uji ulang, uji login, jadwal, dan rencana AI; constraint `CHECK` basis data di belakangnya | `api/app/gate.py`; `api/app/scanning/dispatch.py` (`_start_refusal`, `enforce_gate`); `api/app/routers/scans.py`; `api/app/scanning/retest.py`; `api/app/models.py` (`Project`, `Target` constraints) | `test_gate.py::test_unverified_target_is_blocked`, `::test_window_closed_is_blocked`, `::test_closed_project_blocks_even_a_ready_target` (11 pengujian dalam berkas itu); `test_scan_queue.py::test_a_queued_scan_is_blocked_if_the_gate_fails_when_it_starts`, `::test_revoking_verification_ends_the_scan_running_on_that_target`, `::test_a_scan_ends_when_its_window_runs_out`, `::test_the_executor_learns_of_a_withdrawal_made_by_another_process`; `test_review_flow.py::test_a_retest_is_not_started_when_the_gate_has_closed`; `test_auth_scan.py::test_test_login_blocked_when_not_actionable`. Constraint tersebut tidak diuji secara langsung (`OI-27`) |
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
| SEC-39 | Isolasi jaringan basis data dan MobSF | Akses langsung ke basis data; MobSF menghubungi internet | Jaringan `data` internal (compose offline); jaringan `mobsf` internal (compose root); tidak ada port API, basis data, atau MobSF yang dipublikasikan | `compose.yaml` (`networks`, layanan `mobsf`); `deploy/docker-compose.offline.yml` | Tidak ada pengujian otomatis atas isolasi; job CI `compose` hanya membuktikan bahwa worker dapat menjangkau MobSF (`OI-24`) |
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

**Keputusan.** Kedua mode didukung. `RS_SCAN_WORKER=embedded` (nilai bawaan, dipakai oleh berkas compose offline dan Coolify) menjalankan pemindaian di API. `RS_SCAN_WORKER=external` (`compose.yaml` root) membuat API hanya memasukkan pemindaian yang disetujui ke antrean; `python -m app.worker`, yang dibangun dari image yang sama, mengklaimnya dengan `SELECT … FOR UPDATE SKIP LOCKED`. Permintaan berhenti dan kill switch disampaikan melalui basis data, dan setiap eksekutor menulis heartbeat agar pemindaian milik eksekutor yang hilang dapat ditutup.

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

Setiap entri telah diperiksa terhadap kode pada commit `814d332`. Bila sebuah dokumen tinjauan mencantumkan keterbatasan yang sejak itu telah dihilangkan dari kode, entri tersebut tidak dimasukkan dan pernyataan yang usang dicatat di Lampiran C. Butir di §10.2 tidak tersedia di versi ini dan tidak boleh muncul dalam prosedur.

### 10.1 Keterbatasan build yang didokumentasikan

| LIM-NN | Keterbatasan atau butir yang direncanakan | Dampak | Status | Sumber |
|---|---|---|---|---|
| LIM-01 | Keempat kelas pemeriksaan destruktif (injeksi SQL aktif, brute force, injeksi perintah, penyalahgunaan unggahan berkas) masih berupa stub | Pemindaian destruktif tidak mengirim lalu lintas destruktif dan tidak menghasilkan temuan untuk kelas-kelas tersebut; rencana dan linimasa menyatakannya | Sesuai build, disengaja (`DEC-06`) | `api/app/scanning/destructive.py`, `api/tests/test_destructive.py` |
| LIM-02 | Di dalam tunnel `CONNECT` HTTPS, proxy keluar hanya menegakkan host, port, jendela waktu, dan alamat, tidak menegakkan metode, path yang dikecualikan, atau anggaran permintaan | Path target yang dikecualikan tidak mengikat Nuclei atau ZAP melalui HTTPS; sebagai gantinya, templat Nuclei dengan metode tidak aman ditahan oleh penyaring templat | Sesuai build | `api/app/scanning/egress_proxy.py`, `api/app/scanning/nuclei_screen.py`, `docs/REVIEW.md` (§3) |
| LIM-03 | Tidak ada pengurungan eksekutor pemindaian pada lapisan jaringan yang disertakan | Bila sebuah engine membuka koneksi di luar proxy, hanya firewall host yang akan menghentikannya; operator harus menyediakannya | Sesuai build; disarankan kepada operator | `deploy/README.md` (Network posture), `docs/review-2026-11-12.md` (§5 "Still open") |
| LIM-04 | Kill switch dan Stop menjangkau pemindaian yang dijalankan worker eksternal dalam satu interval polling, bukan pada permintaan berikutnya | Lalu lintas lanjutan selama paling lama `RS_SCAN_POLL_SECONDS` (bawaan 2 s) setelah penghentian | Sesuai build | `api/app/scanning/killswitch.py`, `deploy/README.md` (Running scans in a separate worker) |
| LIM-05 | Temuan disimpan saat eksekusi berakhir, bukan per tahap | Eksekutor yang dimatikan paksa kehilangan temuan dari pemindaian yang sedang dijalankannya; log permintaan dan tahap yang tercatat tetap ada | Sesuai build | `deploy/README.md`, `docs/scanner-review-2026-11-13.md` (§0) |
| LIM-06 | Batas laju per target berlaku per proses | API (uji ulang, uji login) dan setiap worker mengatur laju terhadap target secara terpisah; Nuclei dan ZAP mengatur lajunya sendiri | Sesuai build | `api/app/scanning/target_rate.py` |
| LIM-07 | Uji ulang, uji login, dan pemeriksaan kepemilikan berjalan di proses API, juga ketika worker eksternal menjalankan pemindaian | Kontainer API juga mengirim lalu lintas ke target dan memerlukan izin firewall yang sama; uji ulang yang sedang berlangsung berakhir saat API di-restart | Sesuai build (`OI-28`) | `api/app/routers/findings.py` (retest thread), `api/app/scanning/retest.py`, `api/app/routers/targets.py` |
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
| LIM-19 | Menonaktifkan pengguna tidak mencabut token API-nya | Mengaktifkan kembali pengguna membuat setiap token yang belum kedaluwarsa dan belum dicabut berfungsi lagi | Sesuai build (`OI-20`) | `api/app/routers/users.py`, `api/app/api_tokens.py` (`authenticate`) |
| LIM-20 | Token API penuh (bukan baca-saja) milik `Admin` dapat mengubah konfigurasi yang bukan persetujuan atau pemberian izin | Token Admin yang bocor dapat, misalnya, mengubah konfigurasi pemindaian atau kanal notifikasi | Sesuai build | `api/app/deps.py` (`require_human`), `docs/REVIEW.md` (§3) |
| LIM-21 | Paket definisi `remediation-kb` dan `taxonomy` ditolak sebagai `unsupported`, sedangkan kind `PageSignatureSet`, `CheckCatalog`, `SecretPatternSet`, dan `LibrarySignatureSet` dikenali tetapi tidak dibaca | Hal yang dijelaskannya masih tertanam dalam kode; paket yang membawa kind tersebut tetap terpasang, dan hasil impor menyebutnya sebagai tidak dibaca | Sesuai build | `api/app/offline/packages.py` (`SUPPORTED`), `api/app/offline/defs.py` |
| LIM-22 | Integrasi belum diuji terhadap layanan sungguhan: sinkronisasi Jira dan GitHub, SMTP dengan TLS implisit (port 465), penyedia AI, OIDC terhadap penyedia identitas, dua worker sekaligus | Perilaku terhadap layanan tersebut hanya bersandar pada dokumentasi dan tiruan (fake) | Celah verifikasi yang masih terbuka | `docs/REVIEW.md` (§3), `.github/workflows/ci.yml` |
| LIM-23 | `api/vendor-keys/` tidak berisi kunci pada commit `814d332` | Image yang dibangun dari tree ini hanya memercayai `RS_VENDOR_PUBLIC_KEY`, atau tidak ada sama sekali (Community); image rilis harus menambahkan kunci vendor | Langkah rilis | `api/vendor-keys/README.md`, `api/app/offline/trust.py`, `docs/review-2026-11-12.md` (§5 "Still open") |
| LIM-24 | `compose.yaml` root memakai `development` sebagai nilai bawaan `RS_ENV` | Pemeriksaan produksi atas kunci rahasia dan kunci vendor hanya berlaku bila operator mengatur `RS_ENV`; berkas offline dan Coolify mengatur `production` | Sesuai build | `compose.yaml`, `api/app/config.py` (`is_development`) |
| LIM-25 | Dalam mode embedded (nilai bawaan, serta berkas offline dan Coolify), me-restart API mengakhiri pemindaian yang sedang berjalan | Pemindaian tersebut ditandai gagal (terputus) saat start berikutnya; pemindaian dalam antrean dipertahankan | Sesuai build (`DEC-03`) | `deploy/README.md` (Running scans in a separate worker), `api/app/main.py` (`_startup_sync`) |
| LIM-26 | Unggahan dokumen dibaca utuh ke memori dan tipenya ditentukan oleh `Content-Type` yang dideklarasikan | Hingga 16 MB per unggahan di memori (batas permintaan di §7.4.1; batas berkas 15 MB diperiksa setelah pembacaan); isi berkas tidak diperiksa terhadap tipe yang dideklarasikannya | Sesuai build (`OI-33`) | `api/app/documents.py`, `docs/REVIEW.md` (§3) |
| LIM-27 | Pemindaian berjalan milik eksekutor yang hilang ditutup, bukan diambil alih oleh eksekutor lain | Pemindaian harus direncanakan dan disetujui ulang | Sesuai build | `api/app/scanning/monitor.py`, `docs/REVIEW.md` (§3, "Not started") |

**Sumber:** sebagaimana dicantumkan per baris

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

**Sumber:** sebagaimana dicantumkan per baris
