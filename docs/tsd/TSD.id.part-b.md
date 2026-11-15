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
