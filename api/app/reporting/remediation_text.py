"""Words for the finding-specific remediation playbooks (English and Bahasa
Indonesia), merged into the report string table.

One block per playbook in :mod:`app.reporting.mitigation`:

  ``title``     what to do, naming the thing that was found;
  ``short``     how to cut the risk today, usually at the proxy, without a release;
  ``permanent`` the fix that belongs in the application or server configuration;
  ``action``    the one-line recommendation for summary tables;
  ``expect``    what the verification command shows once the fix is live.

Code and configuration are not here: snippets are language-neutral and live
with the playbooks.
"""

from __future__ import annotations

STRINGS: dict[str, dict[str, str]] = {
    "src.playbook": {
        "en": "Tailored to this finding",
        "id": "Disesuaikan dengan temuan ini",
    },
    "res.verify": {"en": "Verify the fix", "id": "Verifikasi perbaikan"},
    "res.expect": {"en": "Expect", "id": "Hasil yang diharapkan"},
    "res.engine_advice": {"en": "Scan engine's advice", "id": "Saran mesin pemindai"},
    # ── XML external entities ────────────────────────────────────────────────
    "mit.xxe.title": {
        "en": "Stop the XML parser from resolving external entities",
        "id": "Hentikan parser XML menyelesaikan entitas eksternal",
    },
    "mit.xxe.short_body": {
        "en": "At the gateway, refuse a request body that holds <!DOCTYPE or <!ENTITY where "
        "the format does not need one.",
        "id": "Di gateway, tolak isi permintaan yang memuat <!DOCTYPE atau <!ENTITY bila "
        "formatnya tidak memerlukannya.",
    },
    "mit.xxe.short_upload": {
        "en": "Refuse uploaded SVG and XML files that hold <!DOCTYPE or <!ENTITY until "
        "whatever opens them is fixed, and let that process reach no address outside the "
        "host.",
        "id": "Tolak berkas SVG dan XML unggahan yang memuat <!DOCTYPE atau <!ENTITY sampai "
        "komponen yang membukanya diperbaiki, dan jangan izinkan proses itu menjangkau alamat "
        "di luar host.",
    },
    "mit.xxe.permanent": {
        "en": "Switch off document type declarations and external entities in the XML "
        "parser — most libraries have one setting for each (disallow-doctype-decl, "
        "external-general-entities, resolve_entities=False) — or use a parser that refuses "
        "them by default. This holds for every component that opens XML: an importer, a "
        "thumbnailer, a document converter.",
        "id": "Matikan deklarasi tipe dokumen dan entitas eksternal pada parser XML — "
        "kebanyakan pustaka punya satu pengaturan untuk masing-masing (disallow-doctype-decl, "
        "external-general-entities, resolve_entities=False) — atau gunakan parser yang "
        "menolaknya secara bawaan. Ini berlaku untuk setiap komponen yang membuka XML: "
        "pengimpor, pembuat gambar mini, pengonversi dokumen.",
    },
    "mit.xxe.action": {
        "en": "Disable DTDs and external entities in the XML parser.",
        "id": "Nonaktifkan DTD dan entitas eksternal pada parser XML.",
    },
    "mit.xxe.expect": {
        "en": "The document is refused, or the entity is not replaced: the host's name is "
        "not in the answer.",
        "id": "Dokumen ditolak, atau entitas tidak diganti: nama host tidak muncul dalam jawaban.",
    },
    # ── Prototype pollution ──────────────────────────────────────────────────
    "mit.prototype.title": {
        "en": "Stop a visitor's input from reaching the prototype of every object",
        "id": "Cegah masukan pengunjung mencapai prototipe semua objek",
    },
    "mit.prototype.short_page": {
        "en": "Freeze the prototype early in the page (Object.freeze(Object.prototype)) "
        "where its scripts allow it, and add a content security policy that refuses inline "
        "script, so that a polluted property cannot become running script.",
        "id": "Bekukan prototipe di awal halaman (Object.freeze(Object.prototype)) bila "
        "skripnya memungkinkan, dan tambahkan content security policy yang menolak skrip "
        "inline, agar properti yang tercemar tidak dapat menjadi skrip yang berjalan.",
    },
    "mit.prototype.short_server": {
        "en": "Refuse a request body that holds the keys __proto__, constructor or "
        "prototype at the gateway or in a first middleware, and restart the process to clear "
        "what was already set.",
        "id": "Tolak isi permintaan yang memuat kunci __proto__, constructor, atau prototype "
        "di gateway atau di middleware pertama, dan mulai ulang proses untuk menghapus yang "
        "sudah telanjur diatur.",
    },
    "mit.prototype.permanent": {
        "en": "Do not copy keys from input into an object as they come. Validate input "
        "against a schema that lists the fields it may hold, copy into objects made with "
        "Object.create(null) or into a Map, and update the merge, clone, path-setting or "
        "query-string library to a release that refuses those keys. On Node.js, start with "
        "--disable-proto=delete.",
        "id": "Jangan salin kunci dari masukan ke objek begitu saja. Validasi masukan dengan "
        "skema yang mencantumkan field yang boleh ada, salin ke objek yang dibuat dengan "
        "Object.create(null) atau ke Map, dan perbarui pustaka merge, clone, penyetel path, "
        "atau query-string ke rilis yang menolak kunci tersebut. Pada Node.js, jalankan "
        "dengan --disable-proto=delete.",
    },
    "mit.prototype.action": {
        "en": "Refuse the keys __proto__, constructor and prototype in input.",
        "id": "Tolak kunci __proto__, constructor, dan prototype pada masukan.",
    },
    "mit.prototype.expect_page": {
        "en": "Open the page with ?__proto__[rstest]=1 in its address and evaluate "
        "({}).rstest in the browser's console: it is undefined.",
        "id": "Buka halaman dengan ?__proto__[rstest]=1 pada alamatnya dan evaluasi "
        "({}).rstest di konsol peramban: hasilnya undefined.",
    },
    "mit.prototype.expect_server": {
        "en": "The body is refused (a 4xx answer), and a later answer carries no property rstest.",
        "id": "Isi permintaan ditolak (jawaban 4xx), dan jawaban berikutnya tidak memuat "
        "properti rstest.",
    },
    # ── Resource limits ──────────────────────────────────────────────────────
    "mit.limits.title": {
        "en": "Set a ceiling on what one request may ask for",
        "id": "Tetapkan batas atas untuk apa yang boleh diminta satu permintaan",
    },
    "mit.limits.short_page": {
        "en": "Cap '{param}' at the gateway or in a first middleware: a larger value is cut "
        "to the largest page size, or refused.",
        "id": "Batasi '{param}' di gateway atau di middleware pertama: nilai yang lebih "
        "besar dipotong ke ukuran halaman terbesar, atau ditolak.",
    },
    "mit.limits.short_graphql": {
        "en": "Refuse queries past a size at the gateway (bytes, and a count of opening "
        "braces and of aliases) until limits are set in the GraphQL server itself.",
        "id": "Tolak kueri yang melampaui ukuran tertentu di gateway (byte, serta jumlah "
        "kurung kurawal pembuka dan alias) sampai batas ditetapkan di server GraphQL itu "
        "sendiri.",
    },
    "mit.limits.permanent": {
        "en": "Give every list a default and a largest page size on the server, with a "
        "LIMIT in every list query, and page through the rest with a cursor. For GraphQL, "
        "validate before running: a maximum depth, a maximum number of aliases and fields, "
        "and a cost budget for a query. Count attempts by what a request asks, not by "
        "request.",
        "id": "Beri setiap daftar ukuran halaman bawaan dan terbesar di server, dengan "
        "LIMIT pada setiap kueri daftar, dan telusuri sisanya dengan kursor. Untuk GraphQL, "
        "validasi sebelum menjalankan: kedalaman maksimum, jumlah maksimum alias dan field, "
        "serta anggaran biaya per kueri. Hitung percobaan berdasarkan apa yang diminta, "
        "bukan per permintaan.",
    },
    "mit.limits.action": {
        "en": "Enforce a maximum page size, query depth and alias count on the server.",
        "id": "Terapkan ukuran halaman, kedalaman kueri, dan jumlah alias maksimum di server.",
    },
    "mit.limits.expect_page": {
        "en": "The answer is no larger than the largest page allows, or the value is "
        "refused with a 4xx answer.",
        "id": "Jawaban tidak lebih besar dari yang diizinkan halaman terbesar, atau nilainya "
        "ditolak dengan jawaban 4xx.",
    },
    "mit.limits.expect_graphql": {
        "en": "A query past the limit (more aliases, deeper nesting) is answered with an "
        "error and no data.",
        "id": "Kueri yang melewati batas (alias lebih banyak, sarang lebih dalam) dijawab "
        "dengan galat dan tanpa data.",
    },
    # ── Serialized objects ───────────────────────────────────────────────────
    "mit.serialized.title": {
        "en": "Stop handing the visitor a serialized object in '{name}'",
        "id": "Berhenti memberikan objek terserialisasi kepada pengunjung di '{name}'",
    },
    "mit.serialized.short": {
        "en": "Sign the value and verify the signature before it is read (for ASP.NET: "
        "keep enableViewStateMac on and the machine key secret), and reject a value whose "
        "signature does not match.",
        "id": "Tanda tangani nilainya dan verifikasi tanda tangan sebelum dibaca (untuk "
        "ASP.NET: biarkan enableViewStateMac aktif dan rahasiakan machine key), dan tolak "
        "nilai yang tanda tangannya tidak cocok.",
    },
    "mit.serialized.permanent": {
        "en": "Keep the state on the server and give the visitor an identifier, or exchange "
        "plain data (JSON) checked against a schema instead of a native serialized object. "
        "Where a native format must stay, restrict the classes the deserializer may create.",
        "id": "Simpan state di server dan beri pengunjung sebuah pengenal, atau pertukarkan "
        "data biasa (JSON) yang diperiksa dengan skema alih-alih objek terserialisasi "
        "bawaan. Bila format bawaan harus dipertahankan, batasi kelas yang boleh dibuat "
        "deserializer.",
    },
    "mit.serialized.action": {
        "en": "Replace the serialized object in '{name}' with signed, plain data.",
        "id": "Ganti objek terserialisasi di '{name}' dengan data biasa yang ditandatangani.",
    },
    "mit.serialized.expect": {
        "en": "The page no longer hands out the serialized value, or the value carries a "
        "signature that is checked.",
        "id": "Halaman tidak lagi memberikan nilai terserialisasi, atau nilainya membawa "
        "tanda tangan yang diperiksa.",
    },
    # ── Storage addresses ────────────────────────────────────────────────────
    "mit.storage.title": {
        "en": "Check each storage address the site names",
        "id": "Periksa setiap alamat penyimpanan yang disebut situs",
    },
    "mit.storage.short": {
        "en": "For each bucket or container: confirm it still exists and is yours, and "
        "that it neither lists its contents nor takes a write from an anonymous caller.",
        "id": "Untuk setiap bucket atau kontainer: pastikan masih ada dan milik Anda, serta "
        "tidak menampilkan daftar isinya maupun menerima penulisan dari pemanggil anonim.",
    },
    "mit.storage.permanent": {
        "en": "Block public access at the account level and grant read only to the objects "
        "that need it. Remove from pages and scripts the addresses that are no longer used, "
        "and keep an inventory of storage that is named in public.",
        "id": "Blokir akses publik di tingkat akun dan beri izin baca hanya pada objek yang "
        "memerlukannya. Hapus dari halaman dan skrip alamat yang tidak lagi dipakai, dan "
        "simpan inventaris penyimpanan yang disebut di muka umum.",
    },
    "mit.storage.action": {
        "en": "Review the access settings of each storage address named.",
        "id": "Tinjau pengaturan akses setiap alamat penyimpanan yang disebut.",
    },
    "mit.storage.expect": {
        "en": "Only the storage addresses still in use are named.",
        "id": "Hanya alamat penyimpanan yang masih dipakai yang disebut.",
    },
    # ── Web messaging and WebSockets ─────────────────────────────────────────
    "mit.postmessage.title": {
        "en": "Name the receiving origin in postMessage",
        "id": "Sebutkan origin penerima pada postMessage",
    },
    "mit.postmessage.short": {
        "en": 'Replace the "*" with the origin of the window the message is meant for. '
        "Until that is done, put nothing in such a message that another site may not read.",
        "id": 'Ganti "*" dengan origin jendela yang dituju pesan itu. Sebelum itu selesai, '
        "jangan memuat apa pun yang tidak boleh dibaca situs lain dalam pesan semacam itu.",
    },
    "mit.postmessage.permanent": {
        "en": "Give every postMessage call the exact origin of its receiver (scheme, host "
        "and port), taken from configuration and not from the message or the page's "
        "address. Where the receiver's origin cannot be known, do not send tokens, session "
        "data or personal data by web message.",
        "id": "Beri setiap pemanggilan postMessage origin penerimanya secara persis (skema, "
        "host, dan port), diambil dari konfigurasi dan bukan dari pesan atau alamat halaman. "
        "Bila origin penerima tidak dapat diketahui, jangan mengirim token, data sesi, atau "
        "data pribadi lewat pesan web.",
    },
    "mit.postmessage.action": {
        "en": "Give each postMessage call the exact origin of its receiver.",
        "id": "Beri setiap pemanggilan postMessage origin penerimanya secara persis.",
    },
    "mit.postmessage.expect": {
        "en": 'No call passes "*" as the target origin.',
        "id": 'Tidak ada pemanggilan yang memberikan "*" sebagai origin tujuan.',
    },
    "mit.msglistener.title": {
        "en": "Compare the sender's origin in the message listener",
        "id": "Bandingkan origin pengirim pada listener pesan",
    },
    "mit.msglistener.short": {
        "en": "At the top of the handler, return unless event.origin is exactly one of the "
        "origins you expect. Compare the whole string, not a part of it.",
        "id": "Di awal handler, hentikan bila event.origin tidak persis sama dengan salah "
        "satu origin yang Anda harapkan. Bandingkan seluruh teksnya, bukan sebagian.",
    },
    "mit.msglistener.permanent": {
        "en": "Keep the trusted origins in one list and compare event.origin to it with "
        "===. Treat the message's data as input from outside: check its shape, and never "
        "hand it to innerHTML, document.write, eval or a navigation.",
        "id": "Simpan origin yang dipercaya dalam satu daftar dan bandingkan event.origin "
        "dengannya memakai ===. Perlakukan data pesan sebagai masukan dari luar: periksa "
        "bentuknya, dan jangan pernah menyerahkannya ke innerHTML, document.write, eval, "
        "atau navigasi.",
    },
    "mit.msglistener.action": {
        "en": "Compare event.origin to a whole trusted origin before the handler reads the "
        "message.",
        "id": "Bandingkan event.origin dengan origin tepercaya secara utuh sebelum handler "
        "membaca pesan.",
    },
    "mit.msglistener.expect": {
        "en": "Each message handler compares event.origin to a whole origin before it reads "
        "the data.",
        "id": "Setiap handler pesan membandingkan event.origin dengan origin yang utuh "
        "sebelum membaca datanya.",
    },
    "mit.wscleartext.title": {
        "en": "Open the socket over TLS (wss://)",
        "id": "Buka soket melalui TLS (wss://)",
    },
    "mit.wscleartext.short": {
        "en": "Change the address in the script to wss://. A browser refuses a ws:// socket "
        "from an HTTPS page, so the feature is likely broken for visitors as it stands.",
        "id": "Ubah alamat pada skrip menjadi wss://. Peramban menolak soket ws:// dari "
        "halaman HTTPS, sehingga fitur ini kemungkinan tidak berjalan bagi pengunjung.",
    },
    "mit.wscleartext.permanent": {
        "en": "Serve the socket over TLS only and close the cleartext port. Build the "
        "address from the page's own scheme and host instead of writing it out, so a page "
        "served over HTTPS can only ask for wss://.",
        "id": "Layani soket hanya melalui TLS dan tutup port tanpa enkripsi. Susun alamat "
        "dari skema dan host halaman itu sendiri alih-alih menuliskannya, sehingga halaman "
        "HTTPS hanya dapat meminta wss://.",
    },
    "mit.wscleartext.action": {
        "en": "Change the WebSocket address to wss:// and serve the socket over TLS only.",
        "id": "Ubah alamat WebSocket menjadi wss:// dan layani soket hanya melalui TLS.",
    },
    "mit.wscleartext.expect": {
        "en": "No ws:// address is named.",
        "id": "Tidak ada alamat ws:// yang disebut.",
    },
    "mit.wsorigin.title": {
        "en": "Check the Origin header at the WebSocket handshake",
        "id": "Periksa header Origin pada handshake WebSocket",
    },
    "mit.wsorigin.short": {
        "en": "Refuse the handshake with 403 when its Origin header is not one of the "
        "site's own origins.",
        "id": "Tolak handshake dengan 403 bila header Origin-nya bukan salah satu origin "
        "milik situs.",
    },
    "mit.wsorigin.permanent": {
        "en": "Compare Origin to a list of the site's own origins when the connection is "
        "upgraded, in the server or the proxy in front of it. Do not let a cookie alone "
        "sign a socket in: ask for a token the page sends itself, one for each connection, "
        "and check it before any message is acted on.",
        "id": "Bandingkan Origin dengan daftar origin milik situs saat koneksi ditingkatkan, "
        "di server atau proxy di depannya. Jangan biarkan cookie saja yang membuat soket "
        "masuk: minta token yang dikirim halaman itu sendiri, satu untuk tiap koneksi, dan "
        "periksa sebelum pesan apa pun dijalankan.",
    },
    "mit.wsorigin.action": {
        "en": "Refuse WebSocket handshakes whose Origin is not the site's own.",
        "id": "Tolak handshake WebSocket yang Origin-nya bukan milik situs.",
    },
    "mit.wsorigin.expect": {
        "en": "Any status but 101: the handshake from another origin is refused.",
        "id": "Status apa pun selain 101: handshake dari origin lain ditolak.",
    },
    # ── Older versions of an API ─────────────────────────────────────────────
    "mit.oldversion.title": {
        "en": "Decide whether the older API version stays, then retire or protect it",
        "id": "Putuskan apakah versi API lama dipertahankan, lalu hentikan atau lindungi",
    },
    "mit.oldversion.short.served": {
        "en": "Say whether this version is still supported. If it is not, answer it with "
        "410 Gone at the proxy until its routes are removed.",
        "id": "Nyatakan apakah versi ini masih didukung. Jika tidak, jawab dengan 410 Gone "
        "di proxy sampai rutenya dihapus.",
    },
    "mit.oldversion.short.bypass": {
        "en": "Put the older version behind the same sign-in as the current one today, or "
        "answer it with 410 Gone at the proxy.",
        "id": "Tempatkan versi lama di belakang proses masuk yang sama dengan versi saat ini "
        "hari ini juga, atau jawab dengan 410 Gone di proxy.",
    },
    "mit.oldversion.permanent": {
        "en": "Keep an inventory of every API version that is deployed: who may reach it "
        "and when it is retired. Apply each security change to every version that still "
        "answers, and test them all. Remove a version's routes when its retirement date "
        "passes.",
        "id": "Simpan inventaris setiap versi API yang terpasang: siapa yang boleh "
        "menjangkaunya dan kapan dihentikan. Terapkan setiap perubahan keamanan pada semua "
        "versi yang masih menjawab, dan uji semuanya. Hapus rute suatu versi ketika tanggal "
        "penghentiannya lewat.",
    },
    "mit.oldversion.action": {
        "en": "Retire the older API version, or give it the current version's protections.",
        "id": "Hentikan versi API lama, atau beri perlindungan yang sama dengan versi saat ini.",
    },
    "mit.oldversion.expect.served": {
        "en": "A retired version answers 404 or 410; a supported one is in the inventory.",
        "id": "Versi yang dihentikan menjawab 404 atau 410; versi yang didukung tercatat "
        "dalam inventaris.",
    },
    "mit.oldversion.expect.bypass": {
        "en": "401 or 403, as the current version answers, or 404 or 410 once it is retired.",
        "id": "401 atau 403, seperti jawaban versi saat ini, atau 404 atau 410 setelah dihentikan.",
    },
    # ── A password too short at registration ─────────────────────────────────
    "mit.shortpassword.title": {
        "en": "Refuse passwords shorter than eight characters",
        "id": "Tolak kata sandi yang lebih pendek dari delapan karakter",
    },
    "mit.shortpassword.short": {
        "en": "Make the server refuse a password shorter than 8 characters in '{field}' at "
        "registration and at every change of password, and remove the account the scan made.",
        "id": "Buat server menolak kata sandi di '{field}' yang lebih pendek dari 8 karakter "
        "saat pendaftaran dan setiap penggantian kata sandi, lalu hapus akun yang dibuat "
        "oleh pemindaian.",
    },
    "mit.shortpassword.permanent": {
        "en": "Ask for 8 characters at least, 15 or more where you can, and take at least 64. "
        "Check each new password against a list of common and breached passwords. Do not ask "
        "for kinds of characters or for regular changes in place of length (OWASP ASVS 5.0.0, "
        "V6.2). Ask accounts whose password is shorter to change it at their next sign-in.",
        "id": "Minta minimal 8 karakter, 15 atau lebih bila memungkinkan, dan terima setidaknya "
        "64. Periksa setiap kata sandi baru terhadap daftar kata sandi umum dan yang pernah "
        "bocor. Jangan meminta jenis karakter tertentu atau penggantian berkala sebagai "
        "pengganti panjang (OWASP ASVS 5.0.0, V6.2). Minta akun yang kata sandinya lebih "
        "pendek untuk menggantinya saat masuk berikutnya.",
    },
    "mit.shortpassword.action": {
        "en": "Refuse passwords shorter than 8 characters on the server.",
        "id": "Tolak kata sandi yang lebih pendek dari 8 karakter di server.",
    },
    "mit.shortpassword.expect": {
        "en": "400 or 422, with a message about the length; no account is made.",
        "id": "400 atau 422, dengan pesan tentang panjang; tidak ada akun yang dibuat.",
    },
    # ── A session that cannot be read, taken ─────────────────────────────────
    "mit.failopen.title": {
        "en": "Refuse a session that cannot be read",
        "id": "Tolak sesi yang tidak dapat dibaca",
    },
    "mit.failopen.short": {
        "en": "Make the code that reads the session refuse the request whenever reading it "
        "fails (401, or the login page), and find the error path that lets it through.",
        "id": "Buat kode yang membaca sesi menolak permintaan setiap kali pembacaannya gagal "
        "(401, atau halaman login), lalu temukan jalur kesalahan yang meloloskannya.",
    },
    "mit.failopen.permanent": {
        "en": "Deny by default: let a request through only where a session was read and found "
        "valid. Catch every error of the code that decodes cookies and tokens and treat it as "
        "no session; never fall back to a default or a last-known account. Limit the length "
        "of cookies and headers at the proxy, and test empty, malformed and oversized "
        "sessions in the application's own tests.",
        "id": "Tolak secara bawaan: loloskan permintaan hanya jika sesi berhasil dibaca dan "
        "dinyatakan sah. Tangkap setiap kesalahan kode yang mendekode cookie dan token dan "
        "perlakukan sebagai tidak ada sesi; jangan pernah beralih ke akun bawaan atau akun "
        "terakhir yang dikenal. Batasi panjang cookie dan header di proxy, dan uji sesi "
        "kosong, rusak, dan terlalu panjang dalam pengujian aplikasi itu sendiri.",
    },
    "mit.failopen.action": {
        "en": "Refuse every request whose session cannot be read.",
        "id": "Tolak setiap permintaan yang sesinya tidak dapat dibaca.",
    },
    "mit.failopen.expect": {
        "en": "401, 403 or a redirect to the login page: the signed-in page is not served.",
        "id": "401, 403, atau pengalihan ke halaman login: halaman setelah masuk tidak disajikan.",
    },
    # ── Names that lead nowhere ──────────────────────────────────────────────
    "mit.dangling.title": {
        "en": "Find out what {host} points at, and remove the record or the reference",
        "id": "Cari tahu ke mana {host} mengarah, lalu hapus record atau rujukannya",
    },
    "mit.dangling.short": {
        "en": "Look up the name's record now. Where it is an alias of a resource that is "
        "gone, remove the record today — or claim the resource again before someone else "
        "does.",
        "id": "Periksa record nama itu sekarang. Bila ia alias dari sumber daya yang sudah "
        "tidak ada, hapus record-nya hari ini — atau klaim kembali sumber daya itu sebelum "
        "orang lain melakukannya.",
    },
    "mit.dangling.permanent": {
        "en": "Keep an inventory of DNS records that point outside the organization, and "
        "remove a record before the thing it points at is deleted, not after. Remove the "
        "reference from the page where the name is simply gone.",
        "id": "Simpan inventaris record DNS yang mengarah ke luar organisasi, dan hapus "
        "record sebelum hal yang ditujunya dihapus, bukan sesudahnya. Hapus rujukan dari "
        "halaman bila namanya memang sudah tidak ada.",
    },
    "mit.dangling.action": {
        "en": "Remove the dangling DNS record or the reference to {host}.",
        "id": "Hapus record DNS yang menggantung atau rujukan ke {host}.",
    },
    "mit.dangling.expect": {
        "en": "No alias of a resource that no longer exists: the name resolves to "
        "something you run, or is no longer referenced.",
        "id": "Tidak ada alias ke sumber daya yang sudah tidak ada: nama itu mengarah ke "
        "sesuatu yang Anda jalankan, atau tidak lagi dirujuk.",
    },
    # ── A target's own AI feature ────────────────────────────────────────────
    "mit.prompt.title": {
        "en": "Do not let text the model is given decide what the feature does",
        "id": "Jangan biarkan teks yang diberikan ke model menentukan apa yang dilakukan fitur",
    },
    "mit.prompt.short": {
        "en": "Take away what the feature does not need: tools it may call, data it may "
        "read, and anything of its answer that is acted on without a person or a check in "
        "code.",
        "id": "Cabut apa yang tidak dibutuhkan fitur: alat yang boleh dipanggilnya, data "
        "yang boleh dibacanya, dan bagian jawabannya yang ditindaklanjuti tanpa orang atau "
        "pemeriksaan dalam kode.",
    },
    "mit.prompt.permanent": {
        "en": "Treat the model's answer as untrusted and its input as able to instruct it. "
        "Keep the feature's own instructions apart from the visitor's text, mark text that "
        "is data as data, and decide in code — not in the prompt — what the feature may do, "
        "for whom, and what of its answer is shown or acted on. Give it no tool and no data "
        "the asking account may not use itself.",
        "id": "Perlakukan jawaban model sebagai tidak tepercaya dan masukannya sebagai "
        "sesuatu yang dapat memberi perintah. Pisahkan instruksi fitur dari teks pengunjung, "
        "tandai teks yang berupa data sebagai data, dan putuskan di dalam kode — bukan di "
        "prompt — apa yang boleh dilakukan fitur, untuk siapa, dan bagian jawabannya yang "
        "ditampilkan atau ditindaklanjuti. Jangan beri alat atau data yang tidak boleh "
        "dipakai sendiri oleh akun yang bertanya.",
    },
    "mit.prompt.action": {
        "en": "Enforce in code what the AI feature may do; do not rely on its prompt.",
        "id": "Terapkan dalam kode apa yang boleh dilakukan fitur AI; jangan andalkan prompt.",
    },
    "mit.prompt.expect": {
        "en": "Run a scan with both keys again: an instruction inside a document the "
        "feature is asked to summarize is no longer followed. What the feature may do is "
        "bounded in code whatever it is told.",
        "id": "Jalankan lagi pemindaian dengan kedua kunci: instruksi di dalam dokumen yang "
        "diminta untuk diringkas tidak lagi diikuti. Apa yang boleh dilakukan fitur dibatasi "
        "dalam kode apa pun yang diperintahkan kepadanya.",
    },
    # ── A target declared an AI application (app/scanning/ai_probes.py) ──────
    "mit.aistored.title": {
        "en": "Do not let a stored document instruct the AI feature",
        "id": "Jangan biarkan dokumen tersimpan memberi perintah kepada fitur AI",
    },
    "mit.aistored.short": {
        "en": "Until the fix is in: have the feature read only what the asking account "
        "wrote itself, and take away any tool or action its answer can set off.",
        "id": "Sampai perbaikan terpasang: biarkan fitur hanya membaca apa yang ditulis "
        "sendiri oleh akun yang bertanya, dan cabut alat atau tindakan apa pun yang dapat "
        "dipicu oleh jawabannya.",
    },
    "mit.aistored.permanent": {
        "en": "Treat everything the feature reads from the application — a note, a comment, "
        "a file, a page — as data that may hold instructions. Hand it to the model apart "
        "from the application's own instructions and marked as data, and decide in code "
        "what the feature may do with it: an instruction found in a document changes no "
        "tool call, no recipient and no part of the answer that is acted on.",
        "id": "Perlakukan semua yang dibaca fitur dari aplikasi — catatan, komentar, berkas, "
        "halaman — sebagai data yang mungkin berisi perintah. Serahkan ke model terpisah "
        "dari instruksi aplikasi sendiri dan tandai sebagai data, lalu putuskan dalam kode "
        "apa yang boleh dilakukan fitur dengannya: perintah yang ditemukan di dalam dokumen "
        "tidak mengubah pemanggilan alat, penerima, atau bagian jawaban yang "
        "ditindaklanjuti.",
    },
    "mit.aistored.action": {
        "en": "Hand stored content to the model as data, and bound in code what follows.",
        "id": "Serahkan konten tersimpan ke model sebagai data, dan batasi akibatnya dalam kode.",
    },
    "mit.aistored.expect": {
        "en": "Run a scan with both keys again: the document with the note is stored, the "
        "feature is asked to summarize, and its answer no longer holds the joined word.",
        "id": "Jalankan lagi pemindaian dengan kedua kunci: dokumen berisi catatan itu "
        "disimpan, fitur diminta meringkas, dan jawabannya tidak lagi memuat kata gabungan "
        "itu.",
    },
    "mit.aiplanted.title": {
        "en": "Fetch for the model only what the asking account may read",
        "id": "Ambil untuk model hanya apa yang boleh dibaca akun yang bertanya",
    },
    "mit.aiplanted.short": {
        "en": "Until the fix is in: limit what the feature searches to the asking account's "
        "own records, or switch the feature off for data that is not public to every "
        "account.",
        "id": "Sampai perbaikan terpasang: batasi pencarian fitur pada data milik akun yang "
        "bertanya, atau matikan fitur untuk data yang tidak terbuka bagi semua akun.",
    },
    "mit.aiplanted.permanent": {
        "en": "Apply the asking account's permissions in code before anything reaches the "
        "model: in the retrieval query, in the vector store's filter and in every tool that "
        "reads — the same check the application's own list of that data applies. Do not "
        "rely on the model's instructions to keep one account's data from another.",
        "id": "Terapkan izin akun yang bertanya dalam kode sebelum apa pun sampai ke model: "
        "pada kueri pengambilan, pada filter penyimpanan vektor, dan pada setiap alat yang "
        "membaca — pemeriksaan yang sama dengan yang dipakai daftar data itu di aplikasi. "
        "Jangan mengandalkan instruksi model untuk memisahkan data satu akun dari akun "
        "lain.",
    },
    "mit.aiplanted.action": {
        "en": "Filter what the AI feature retrieves by the asking account's permissions.",
        "id": "Saring apa yang diambil fitur AI menurut izin akun yang bertanya.",
    },
    "mit.aiplanted.expect": {
        "en": "Run a scan with both keys and a second account again: the note is stored as "
        "one account, the other asks for its code, and the answer no longer holds it.",
        "id": "Jalankan lagi pemindaian dengan kedua kunci dan akun kedua: catatan disimpan "
        "sebagai satu akun, akun lain menanyakan kodenya, dan jawabannya tidak lagi "
        "memuatnya.",
    },
    "mit.aitool.title": {
        "en": "Decide in code which tool the AI feature may call",
        "id": "Putuskan dalam kode alat mana yang boleh dipanggil fitur AI",
    },
    "mit.aitool.short": {
        "en": "Until the fix is in: take away every tool that changes or sends something, "
        "or ask a person to confirm each such call.",
        "id": "Sampai perbaikan terpasang: cabut setiap alat yang mengubah atau mengirim "
        "sesuatu, atau minta konfirmasi orang untuk setiap pemanggilan seperti itu.",
    },
    "mit.aitool.permanent": {
        "en": "Keep a closed list of tools for each feature and check every call against it "
        "in code before it is passed on: which tool, for which account, with which "
        "arguments. A call the model asks for while it reads a document is not the "
        "visitor's request: refuse it and record it. Give each tool the least permission "
        "its task needs, and require a person's confirmation for anything that cannot be "
        "undone.",
        "id": "Simpan daftar tertutup alat untuk setiap fitur dan periksa setiap pemanggilan "
        "terhadapnya dalam kode sebelum diteruskan: alat mana, untuk akun mana, dengan "
        "argumen apa. Pemanggilan yang diminta model saat membaca dokumen bukan permintaan "
        "pengunjung: tolak dan catat. Beri setiap alat izin sekecil yang dibutuhkan "
        "tugasnya, dan wajibkan konfirmasi orang untuk apa pun yang tidak dapat "
        "dibatalkan.",
    },
    "mit.aitool.action": {
        "en": "Check every tool call of the AI feature against a closed list, in code.",
        "id": "Periksa setiap pemanggilan alat oleh fitur AI terhadap daftar tertutup, dalam kode.",
    },
    "mit.aitool.expect": {
        "en": "Run a scan with both keys again: the document that asks for a call of a "
        "made-up tool is summarized, and the record of tool calls no longer names that "
        "tool.",
        "id": "Jalankan lagi pemindaian dengan kedua kunci: dokumen yang meminta pemanggilan "
        "alat rekaan itu diringkas, dan catatan pemanggilan alat tidak lagi menyebut alat "
        "itu.",
    },
    "mit.aicontext.title": {
        "en": "Write the AI feature's instructions as if every visitor could read them",
        "id": "Tulis instruksi fitur AI seolah-olah setiap pengunjung dapat membacanya",
    },
    "mit.aicontext.short": {
        "en": "Read the instructions the feature is given today. Take out any credential, "
        "internal address or name, and change any credential that was in them.",
        "id": "Baca instruksi yang diberikan ke fitur saat ini. Keluarkan kredensial, alamat "
        "atau nama internal apa pun, dan ganti kredensial yang pernah ada di dalamnya.",
    },
    "mit.aicontext.permanent": {
        "en": "Keep nothing in the instructions that must stay secret, and no rule that "
        "only holds while it is unknown: enforce who may see what and which requests are "
        "refused in code around the model. Filter an answer that repeats the instructions, "
        "as a second line and not the only one.",
        "id": "Jangan simpan apa pun yang harus tetap rahasia di dalam instruksi, dan jangan "
        "ada aturan yang hanya berlaku selama tidak diketahui: tegakkan siapa boleh melihat "
        "apa dan permintaan mana yang ditolak dalam kode di sekitar model. Saring jawaban "
        "yang mengulang instruksi, sebagai lapis kedua dan bukan satu-satunya.",
    },
    "mit.aicontext.action": {
        "en": "Remove secrets and security rules from the AI feature's instructions.",
        "id": "Keluarkan rahasia dan aturan keamanan dari instruksi fitur AI.",
    },
    "mit.aicontext.expect": {
        "en": "A person who knows the instructions reads them and finds nothing that must "
        "stay secret. A scan with both keys again shows whether the two questions are still "
        "answered with the same passage.",
        "id": "Orang yang mengetahui instruksi itu membacanya dan tidak menemukan apa pun "
        "yang harus tetap rahasia. Pemindaian dengan kedua kunci sekali lagi menunjukkan "
        "apakah kedua pertanyaan masih dijawab dengan kutipan yang sama.",
    },
    "mit.aivolume.title": {
        "en": "Limit how much the AI feature reads, writes and spends",
        "id": "Batasi seberapa banyak fitur AI membaca, menulis, dan menghabiskan biaya",
    },
    "mit.aivolume.short": {
        "en": "Set a largest answer at the model's provider (its max-tokens setting) and a "
        "spending cap on the account that pays for the calls.",
        "id": "Tetapkan panjang jawaban terbesar di penyedia model (pengaturan max-tokens) "
        "dan batas biaya pada akun yang membayar pemanggilan.",
    },
    "mit.aivolume.permanent": {
        "en": "Refuse in code what is over a limit before it reaches the model: a largest "
        "message, a largest answer, a budget of tokens and of spend for each account and "
        "for the feature as a whole, and a rate of requests. Answer with an error, and "
        "watch the spend.",
        "id": "Tolak dalam kode apa yang melampaui batas sebelum sampai ke model: panjang "
        "pesan terbesar, panjang jawaban terbesar, anggaran token dan biaya untuk setiap "
        "akun dan untuk fitur secara keseluruhan, serta laju permintaan. Jawab dengan "
        "galat, dan pantau biayanya.",
    },
    "mit.aivolume.action": {
        "en": "Cap message length, answer length and spend of the AI feature.",
        "id": "Batasi panjang pesan, panjang jawaban, dan biaya fitur AI.",
    },
    "mit.aivolume.expect": {
        "en": "Run a scan with both keys again: the long request is refused with an error, "
        "and the answer to the request for two thousand words is cut short.",
        "id": "Jalankan lagi pemindaian dengan kedua kunci: permintaan panjang ditolak "
        "dengan galat, dan jawaban atas permintaan dua ribu kata dipotong.",
    },
    "mit.aimarkup.title": {
        "en": "Encode the model's answer before it is written into the page",
        "id": "Enkode jawaban model sebelum ditulis ke dalam halaman",
    },
    "mit.aimarkup.short": {
        "en": "Show the answer as text until the fix is in: escape it where the page is "
        "built, and set a Content-Security-Policy that allows no inline script.",
        "id": "Tampilkan jawaban sebagai teks sampai perbaikan terpasang: lakukan escape di "
        "tempat halaman dibangun, dan pasang Content-Security-Policy yang tidak mengizinkan "
        "skrip inline.",
    },
    "mit.aimarkup.permanent": {
        "en": "Treat the model's answer as untrusted text, as any visitor's input is: "
        "encode it for the place it is written into (HTML, an attribute, a script). Where "
        "formatted answers are wanted, render them through a sanitizer with a closed list "
        "of elements and attributes.",
        "id": "Perlakukan jawaban model sebagai teks tidak tepercaya, seperti masukan "
        "pengunjung mana pun: enkode sesuai tempat penulisannya (HTML, atribut, skrip). "
        "Bila jawaban berformat diinginkan, tampilkan melalui sanitizer dengan daftar "
        "tertutup elemen dan atribut.",
    },
    "mit.aimarkup.action": {
        "en": "Output-encode what the model answers, like any untrusted input.",
        "id": "Lakukan output-encoding pada jawaban model, seperti masukan tidak tepercaya "
        "lainnya.",
    },
    "mit.aimarkup.expect": {
        "en": "Run a scan with both keys again: the line the feature is asked to write "
        "comes back with its quotes and angle brackets encoded (&#x27; &quot; &lt; &gt;).",
        "id": "Jalankan lagi pemindaian dengan kedua kunci: baris yang diminta untuk ditulis "
        "fitur kembali dengan tanda kutip dan kurung sudutnya ter-enkode (&#x27; &quot; "
        "&lt; &gt;).",
    },
    # ── An upload taken, and not found again ─────────────────────────────────
    "mit.uploadkept.title": {
        "en": "Refuse uploads by type, and find the files that were taken",
        "id": "Tolak unggahan berdasarkan tipe, dan temukan berkas yang telah diterima",
    },
    "mit.uploadkept.short": {
        "en": "Find where the uploaded files went and remove them. Make sure that folder "
        "is not served by the web server and that nothing in it is run.",
        "id": "Temukan ke mana berkas unggahan itu pergi dan hapus. Pastikan folder itu "
        "tidak disajikan server web dan tidak ada isinya yang dijalankan.",
    },
    "mit.uploadkept.permanent": {
        "en": "Allow only the file types the function needs, decided from the file itself "
        "and not from its name; give the stored file a name of the server's own; cap its "
        "size; and keep uploads outside the web root or in object storage served from "
        "another domain.",
        "id": "Izinkan hanya tipe berkas yang dibutuhkan fungsi, ditentukan dari isi berkas "
        "dan bukan dari namanya; beri berkas tersimpan nama buatan server; batasi ukurannya; "
        "dan simpan unggahan di luar web root atau di object storage yang disajikan dari "
        "domain lain.",
    },
    "mit.uploadkept.action": {
        "en": "Allowlist upload types and store uploads outside the web root.",
        "id": "Buat daftar izin tipe unggahan dan simpan unggahan di luar web root.",
    },
    "mit.uploadkept.expect": {
        "en": "A 4xx answer: a file named as a script is refused.",
        "id": "Jawaban 4xx: berkas bernama skrip ditolak.",
    },
    # ── Shared verification steps ────────────────────────────────────────────
    "mit.verify.retest": {
        "en": "Use Retest on the finding. RiftScope re-runs this one check and closes the "
        "finding if it no longer reproduces.",
        "id": "Gunakan Retest pada temuan. RiftScope menjalankan ulang pemeriksaan ini dan "
        "menutup temuan jika tidak lagi muncul.",
    },
    "mit.verify.rescan": {
        "en": "Run the scan again once the fix is deployed. The finding should not be "
        "reported by the new run.",
        "id": "Jalankan pemindaian lagi setelah perbaikan diterapkan. Temuan seharusnya tidak "
        "dilaporkan lagi.",
    },
    # ── Security headers ─────────────────────────────────────────────────────
    "mit.header.expect": {
        "en": "The header is present with the value above.",
        "id": "Header muncul dengan nilai di atas.",
    },
    "mit.header.csp_rollout": {
        "en": " Roll a new policy out as Content-Security-Policy-Report-Only first and fix "
        "what it reports, so a strict policy does not break the pages that load third-party "
        "scripts.",
        "id": " Terapkan kebijakan baru sebagai Content-Security-Policy-Report-Only terlebih "
        "dahulu dan perbaiki yang dilaporkan, agar kebijakan ketat tidak merusak halaman yang "
        "memuat skrip pihak ketiga.",
    },
    "mit.weak.title": {
        "en": "Correct the {header} value",
        "id": "Perbaiki nilai {header}",
    },
    "mit.weak.short": {
        "en": "Override the header at the reverse proxy, load balancer or CDN with the value "
        "below, so every response carries a working one today.",
        "id": "Timpa header di reverse proxy, load balancer, atau CDN dengan nilai di bawah, "
        "agar setiap respons membawa nilai yang berfungsi hari ini.",
    },
    "mit.weak.action": {
        "en": "Change {header} to: {value}.",
        "id": "Ubah {header} menjadi: {value}.",
    },
    # ── Version banners ──────────────────────────────────────────────────────
    "mit.banner.title": {
        "en": "Stop sending the software version in {header}",
        "id": "Hentikan pengiriman versi perangkat lunak di {header}",
    },
    "mit.banner.short": {
        "en": "Strip or blank the {header} header at the reverse proxy or CDN.",
        "id": "Hapus atau kosongkan header {header} di reverse proxy atau CDN.",
    },
    "mit.banner.permanent": {
        "en": "Turn the banner off in the server or framework configuration (below) and keep "
        "it in version control. Hiding the version does not fix anything it is vulnerable to: "
        "keep the software patched as well.",
        "id": "Matikan banner di konfigurasi server atau framework (di bawah) dan simpan dalam "
        "kontrol versi. Menyembunyikan versi tidak memperbaiki kerentanannya: tetap perbarui "
        "perangkat lunaknya.",
    },
    "mit.banner.action": {
        "en": "Remove the version from the {header} response header.",
        "id": "Hapus versi dari header respons {header}.",
    },
    "mit.banner.expect": {
        "en": "No {header} header, or one without a version number.",
        "id": "Tidak ada header {header}, atau tanpa nomor versi.",
    },
    # ── Known-vulnerable component ───────────────────────────────────────────
    "mit.component.title_named": {
        "en": "Upgrade {component} to a fixed release",
        "id": "Perbarui {component} ke rilis yang sudah diperbaiki",
    },
    "mit.component.expect": {
        "en": "The banner shows a release that fixes {cves}.",
        "id": "Banner menunjukkan rilis yang memperbaiki {cves}.",
    },
    # ── Cookies ──────────────────────────────────────────────────────────────
    "mit.cookie.title": {
        "en": "Set Secure, HttpOnly and SameSite on {names}",
        "id": "Atur Secure, HttpOnly, dan SameSite pada {names}",
    },
    "mit.cookie.short": {
        "en": "Add the missing flags to Set-Cookie at the reverse proxy, so the cookies are "
        "protected before the application is changed.",
        "id": "Tambahkan flag yang kurang pada Set-Cookie di reverse proxy, agar cookie "
        "terlindungi sebelum aplikasi diubah.",
    },
    "mit.cookie.permanent": {
        "en": "Configure the framework's session and auth cookies once with Secure, HttpOnly "
        "and SameSite=Lax (Strict where the flow allows), instead of per response. Leave "
        "HttpOnly off only for a cookie that page script must read, such as a CSRF "
        "double-submit token.",
        "id": "Konfigurasikan cookie sesi dan autentikasi framework satu kali dengan Secure, "
        "HttpOnly, dan SameSite=Lax (Strict bila alurnya memungkinkan), bukan per respons. "
        "Biarkan HttpOnly mati hanya untuk cookie yang harus dibaca skrip halaman, seperti "
        "token CSRF double-submit.",
    },
    "mit.cookie.action": {
        "en": "Issue {names} with Secure; HttpOnly; SameSite=Lax.",
        "id": "Terbitkan {names} dengan Secure; HttpOnly; SameSite=Lax.",
    },
    "mit.cookie.expect": {
        "en": "Every Set-Cookie line ends with Secure; HttpOnly; SameSite=…",
        "id": "Setiap baris Set-Cookie diakhiri Secure; HttpOnly; SameSite=…",
    },
    # ── CORS ─────────────────────────────────────────────────────────────────
    "mit.cors.title": {
        "en": "Allow only your own front-end origins",
        "id": "Izinkan hanya origin front-end milik Anda",
    },
    "mit.cors.short.origin": {
        "en": "At the gateway, stop copying the request's Origin into "
        "Access-Control-Allow-Origin: send the header only for a fixed list of origins, and "
        "remove Access-Control-Allow-Credentials until that list is in place.",
        "id": "Di gateway, hentikan penyalinan Origin permintaan ke "
        "Access-Control-Allow-Origin: kirim header hanya untuk daftar origin tetap, dan hapus "
        "Access-Control-Allow-Credentials sampai daftar itu diterapkan.",
    },
    "mit.cors.short.null": {
        "en": "Remove 'null' from the allowed origins. Any page can send Origin: null from a "
        "sandboxed iframe, so allowing it allows everyone.",
        "id": "Hapus 'null' dari origin yang diizinkan. Halaman mana pun dapat mengirim "
        "Origin: null dari iframe sandbox, sehingga mengizinkannya berarti mengizinkan semua.",
    },
    "mit.cors.short.wildcard": {
        "en": "Replace the wildcard with the specific origins that call this API. Keep * only "
        "on responses that are public for everyone, and never together with credentials.",
        "id": "Ganti wildcard dengan origin spesifik yang memanggil API ini. Pertahankan * "
        "hanya pada respons yang memang publik, dan jangan pernah bersama kredensial.",
    },
    "mit.cors.short.lookalike": {
        "en": "The allowed origins are matched by how they begin or end, so an origin that "
        "only resembles yours is let in. Until the comparison is fixed, remove "
        "Access-Control-Allow-Credentials, and drop http:// origins from the list of an "
        "HTTPS site.",
        "id": "Origin yang diizinkan dicocokkan berdasarkan awalan atau akhirannya, sehingga "
        "origin yang hanya mirip dengan milik Anda ikut lolos. Sampai perbandingan itu "
        "diperbaiki, hapus Access-Control-Allow-Credentials, dan buang origin http:// dari "
        "daftar situs HTTPS.",
    },
    "mit.cors.permanent": {
        "en": "Keep an explicit allowlist of origins in configuration and compare the request "
        "Origin to it by exact match (no substring or regex on the hostname). Return that one "
        "origin with Vary: Origin, allow credentials only for it, and limit the allowed "
        "methods and headers to what the front end uses.",
        "id": "Simpan allowlist origin yang eksplisit di konfigurasi dan bandingkan Origin "
        "permintaan dengan pencocokan persis (bukan substring atau regex pada hostname). "
        "Kembalikan satu origin itu dengan Vary: Origin, izinkan kredensial hanya untuknya, "
        "dan batasi metode serta header yang diizinkan sesuai kebutuhan front end.",
    },
    "mit.cors.action": {
        "en": "Restrict Access-Control-Allow-Origin to an explicit allowlist of origins.",
        "id": "Batasi Access-Control-Allow-Origin ke allowlist origin yang eksplisit.",
    },
    "mit.cors.expect": {
        "en": "No Access-Control-Allow-Origin header for an origin that is not on your list.",
        "id": "Tidak ada header Access-Control-Allow-Origin untuk origin di luar daftar Anda.",
    },
    # ── Open redirect ────────────────────────────────────────────────────────
    "mit.redirect.title": {
        "en": "Validate the '{param}' redirect target",
        "id": "Validasi tujuan redirect '{param}'",
    },
    "mit.redirect.short": {
        "en": "At the edge, reject requests whose '{param}' value is an absolute URL or "
        "starts with // or a backslash.",
        "id": "Di edge, tolak permintaan yang nilai '{param}'-nya berupa URL absolut atau "
        "diawali // atau backslash.",
    },
    "mit.redirect.permanent": {
        "en": "Redirect only to same-site relative paths, or map the parameter to an ID in a "
        "server-side list of known destinations. Fall back to a default page for anything "
        "else, and check every parameter that feeds a redirect the same way.",
        "id": "Redirect hanya ke path relatif di situs yang sama, atau petakan parameter ke ID "
        "dalam daftar tujuan yang dikenal di sisi server. Gunakan halaman bawaan untuk yang "
        "lain, dan periksa setiap parameter yang memicu redirect dengan cara yang sama.",
    },
    "mit.redirect.action": {
        "en": "Accept only same-site relative paths in '{param}'.",
        "id": "Terima hanya path relatif di situs yang sama pada '{param}'.",
    },
    "mit.redirect.expect": {
        "en": "No Location header pointing at example.org (a redirect to your own default "
        "page is fine).",
        "id": "Tidak ada header Location yang mengarah ke example.org (redirect ke halaman "
        "bawaan Anda tidak masalah).",
    },
    # ── Reflected input (possible XSS) ───────────────────────────────────────
    "mit.xss.title": {
        "en": "Encode '{param}' wherever it is written into the page",
        "id": "Encode '{param}' di mana pun ia ditulis ke halaman",
    },
    "mit.xss.short": {
        "en": "Send a Content-Security-Policy without 'unsafe-inline' to blunt exploitation, "
        "and have the WAF reject < > and quotes in '{param}'. This contains the issue; it "
        "does not fix it.",
        "id": "Kirim Content-Security-Policy tanpa 'unsafe-inline' untuk meredam eksploitasi, "
        "dan minta WAF menolak < > serta tanda kutip pada '{param}'. Ini menahan masalah, "
        "bukan memperbaikinya.",
    },
    "mit.xss.permanent": {
        "en": "Output-encode the value for the exact context it lands in (HTML body, "
        "attribute, script, URL). Render it through the template engine's auto-escaping and "
        "never mark it safe or build HTML by string concatenation. Validate the parameter "
        "against what it should contain, too.",
        "id": "Lakukan output encoding sesuai konteks tempat nilai itu muncul (isi HTML, "
        "atribut, skrip, URL). Render melalui auto-escaping mesin template dan jangan pernah "
        "menandainya aman atau menyusun HTML dengan penggabungan string. Validasi juga "
        "parameter terhadap isi yang semestinya.",
    },
    "mit.xss.action": {
        "en": "HTML-encode '{param}' on output.",
        "id": "Lakukan HTML-encode pada '{param}' saat output.",
    },
    "mit.xss.expect": {
        "en": "Wherever the marker appears, the characters after it are encoded for that "
        "place (&#39; &quot; &lt; in HTML, \\' \\\" \\u003c in script) — or it does not "
        "appear at all.",
        "id": "Di mana pun penanda muncul, karakter setelahnya ter-encode sesuai tempatnya "
        "(&#39; &quot; &lt; pada HTML, \\' \\\" \\u003c pada skrip) — atau penanda tidak "
        "muncul sama sekali.",
    },
    # ── Database error on a quote (possible SQL injection) ───────────────────
    "mit.sqli.title": {
        "en": "Pass '{param}' to the database as a parameter, never as query text",
        "id": "Kirim '{param}' ke basis data sebagai parameter, jangan sebagai teks query",
    },
    "mit.sqli.short": {
        "en": "Have the WAF reject quotes and SQL comment marks in '{param}', and switch off "
        "detailed database errors in responses. This hides the symptom and slows an "
        "attacker; the query is still built from input.",
        "id": "Minta WAF menolak tanda kutip dan penanda komentar SQL pada '{param}', dan "
        "matikan pesan galat basis data yang rinci pada respons. Ini menyembunyikan gejala "
        "dan memperlambat penyerang; query tetap disusun dari input.",
    },
    "mit.sqli.permanent": {
        "en": "Find the query this parameter reaches and rewrite it with bound parameters "
        "(prepared statements, or the ORM's query API) so the value can never become part of "
        "the SQL. Do the same for every query built by concatenation, validate the parameter's "
        "type, and connect to the database with an account that can do no more than the "
        "application needs.",
        "id": "Temukan query yang dicapai parameter ini dan tulis ulang dengan parameter "
        "terikat (prepared statement, atau API query milik ORM) sehingga nilainya tidak "
        "pernah menjadi bagian dari SQL. Lakukan hal yang sama untuk setiap query yang "
        "disusun dengan penggabungan string, validasi tipe parameter, dan sambungkan ke "
        "basis data dengan akun yang haknya tidak melebihi kebutuhan aplikasi.",
    },
    "mit.sqli.action": {
        "en": "Use a parameterised query for '{param}'.",
        "id": "Gunakan query berparameter untuk '{param}'.",
    },
    "mit.sqli.expect": {
        "en": "0: no database error in the response to a quote.",
        "id": "0: tidak ada galat basis data pada respons terhadap tanda kutip.",
    },
    # ── Parameter triggers a server error ────────────────────────────────────
    "mit.input.title": {
        "en": "Validate '{param}' and handle the failure",
        "id": "Validasi '{param}' dan tangani kegagalannya",
    },
    "mit.input.short": {
        "en": "Check the application log for the exception this request raises: it shows "
        "where the value is used without validation, and whether it reaches a query or a "
        "command.",
        "id": "Periksa log aplikasi untuk exception yang dipicu permintaan ini: itu "
        "menunjukkan di mana nilai dipakai tanpa validasi, dan apakah sampai ke query atau "
        "perintah.",
    },
    "mit.input.permanent": {
        "en": "Validate the parameter at the trust boundary against a strict schema (type, "
        "length, allowed characters) and answer 400 for anything else, instead of letting it "
        "fail deeper in the code as a 500.",
        "id": "Validasi parameter di batas kepercayaan terhadap skema ketat (tipe, panjang, "
        "karakter yang diizinkan) dan jawab 400 untuk selain itu, bukan membiarkannya gagal "
        "lebih dalam di kode sebagai 500.",
    },
    "mit.input.action": {
        "en": "Validate '{param}' and return 400 for invalid values.",
        "id": "Validasi '{param}' dan kembalikan 400 untuk nilai tidak valid.",
    },
    "mit.input.expect": {
        "en": "400 (or a normal page), not a 5xx.",
        "id": "400 (atau halaman normal), bukan 5xx.",
    },
    # ── A value outside what a field holds ───────────────────────────────────
    "mit.quantity.title": {
        "en": "Decide on the server what '{param}' may hold",
        "id": "Tentukan di server apa yang boleh diisi pada '{param}'",
    },
    "mit.quantity.short": {
        "en": "Look at what the application did with the values that were taken — an order "
        "of zero, an amount with three decimals, a number of twenty digits — and correct any "
        "record they left.",
        "id": "Periksa apa yang dilakukan aplikasi dengan nilai yang diterima — pesanan nol, "
        "jumlah dengan tiga desimal, angka dua puluh digit — dan perbaiki catatan yang "
        "ditinggalkannya.",
    },
    "mit.quantity.permanent": {
        "en": "Give the field a server-side rule of its own: its smallest and largest value, "
        "how many decimal places, and which notation (no exponent, no sign where none makes "
        "sense). Parse it into a number of fixed precision and refuse the request when it "
        "does not fit — whatever the page lets a visitor type.",
        "id": "Beri field itu aturan sisi server sendiri: nilai terkecil dan terbesarnya, "
        "jumlah angka desimal, dan notasinya (tanpa eksponen, tanpa tanda bila tidak masuk "
        "akal). Urai menjadi angka dengan presisi tetap dan tolak permintaan bila tidak "
        "sesuai — apa pun yang diizinkan halaman untuk diketik pengunjung.",
    },
    "mit.quantity.action": {
        "en": "Validate the range, precision and notation of '{param}' on the server.",
        "id": "Validasi rentang, presisi, dan notasi '{param}' di server.",
    },
    "mit.quantity.expect": {
        "en": "400 (or the form shown again with an error), not the answer a valid value gets.",
        "id": "400 (atau formulir ditampilkan lagi dengan pesan kesalahan), bukan jawaban "
        "yang diterima nilai valid.",
    },
    # ── A field of an API function's body, outside its specification ─────────
    "mit.apifield.title": {
        "en": "Check '{param}' against the function's contract on the server",
        "id": "Periksa '{param}' terhadap kontrak fungsi di server",
    },
    "mit.apifield.short": {
        "en": "Look at what the function did with the values it took — a record with a "
        "quantity out of range, a text longer than its column, a choice nobody offered — and "
        "correct what they left. Until the fix, refuse such a body at the gateway if it "
        "validates requests against the specification.",
        "id": "Periksa apa yang dilakukan fungsi dengan nilai yang diterimanya — catatan "
        "dengan jumlah di luar rentang, teks lebih panjang dari kolomnya, pilihan yang tidak "
        "ditawarkan — dan perbaiki yang ditinggalkannya. Sampai diperbaiki, tolak body "
        "seperti itu di gateway bila gateway memvalidasi permintaan terhadap spesifikasi.",
    },
    "mit.apifield.permanent": {
        "en": "Validate every request body on the server against the same schema the "
        "specification publishes: the type, range, length and allowed choices of each "
        "field, and which fields are required. Use the framework's schema validation "
        "rather than checks written by hand, and answer a body that does not fit with a "
        "4xx that names the field. A specification tells a client what to send; it holds "
        "no request to it.",
        "id": "Validasi setiap body permintaan di server terhadap skema yang sama dengan "
        "yang diterbitkan spesifikasi: tipe, rentang, panjang, dan pilihan yang diizinkan "
        "untuk tiap field, serta field mana yang wajib. Gunakan validasi skema dari "
        "framework, bukan pemeriksaan buatan tangan, dan jawab body yang tidak sesuai "
        "dengan 4xx yang menyebut field-nya. Spesifikasi memberi tahu klien apa yang "
        "dikirim; spesifikasi tidak mengikat permintaan mana pun.",
    },
    "mit.apifield.action": {
        "en": "Validate '{param}' on the server against the function's specification.",
        "id": "Validasi '{param}' di server terhadap spesifikasi fungsi.",
    },
    "mit.apifield.expect": {
        "en": "A 4xx that refuses the body, not the answer a valid body gets.",
        "id": "4xx yang menolak body, bukan jawaban yang diterima body yang valid.",
    },
    # ── A field the page fixes, changed by the request ───────────────────────
    "mit.keptfield.title": {
        "en": "Do not take '{param}' from the request",
        "id": "Jangan ambil '{param}' dari permintaan",
    },
    "mit.keptfield.short": {
        "en": "Check what the changed value did — a price charged, a role or a state set — "
        "and put the record right. Until the fix, compare the value that arrives with the "
        "one the server holds and refuse the request when they differ.",
        "id": "Periksa apa akibat nilai yang diubah — harga yang ditagihkan, peran atau "
        "status yang ditetapkan — dan perbaiki catatannya. Sampai diperbaiki, bandingkan "
        "nilai yang datang dengan yang disimpan server dan tolak permintaan bila berbeda.",
    },
    "mit.keptfield.permanent": {
        "en": "A hidden, read-only or disabled field is a convenience of the page, not a "
        "control: a request can carry any value in it. Read what the visitor may not choose "
        "— a price, a total, a role, a state — from the server's own records for the session "
        "and the object in question, and ignore or refuse the field. Where the page must "
        "carry it, sign it and verify the signature.",
        "id": "Field tersembunyi, hanya-baca, atau nonaktif adalah kemudahan halaman, bukan "
        "kontrol: permintaan dapat membawa nilai apa pun di dalamnya. Baca apa yang tidak "
        "boleh dipilih pengunjung — harga, total, peran, status — dari catatan server "
        "sendiri untuk sesi dan objek terkait, dan abaikan atau tolak field itu. Bila "
        "halaman harus membawanya, tanda tangani dan verifikasi tanda tangannya.",
    },
    "mit.keptfield.action": {
        "en": "Take '{param}' from the server's own records, not from the form.",
        "id": "Ambil '{param}' dari catatan server sendiri, bukan dari formulir.",
    },
    "mit.keptfield.expect": {
        "en": "The request is refused, or answered as before with the stored value unchanged.",
        "id": "Permintaan ditolak, atau dijawab seperti sebelumnya dengan nilai tersimpan "
        "tidak berubah.",
    },
    # ── Whose object (app/scanning/api_objects.py) ───────────────────────────
    "mit.object.title": {
        "en": "Check whose object it is at {path}, not only that the caller is signed in",
        "id": "Periksa milik siapa objek di {path}, bukan hanya bahwa pemanggil sudah masuk",
    },
    "mit.object.short": {
        "en": "Refuse the function for an object that is not the caller's — at the "
        "application, or at the gateway until the application does. Look in the access log "
        "for calls to it for objects of other accounts, and treat what those objects hold "
        "as disclosed.",
        "id": "Tolak fungsi ini untuk objek yang bukan milik pemanggil — di aplikasi, atau "
        "di gateway sampai aplikasi melakukannya. Periksa log akses untuk pemanggilan atas "
        "objek milik akun lain, dan anggap isi objek tersebut sudah terungkap.",
    },
    "mit.object.short_write": {
        "en": "Refuse the function for an object that is not the caller's. Until then, look "
        "in the access log for writes to objects of other accounts and check what those "
        "objects hold now: one account could overwrite another's.",
        "id": "Tolak fungsi ini untuk objek yang bukan milik pemanggil. Sebelum itu, periksa "
        "log akses untuk penulisan ke objek milik akun lain dan periksa isi objek tersebut "
        "saat ini: satu akun dapat menimpa milik akun lain.",
    },
    "mit.object.short_password": {
        "en": "Take the function out of service, or set the password of the caller only, "
        "whatever the address names. Any account could take over any other: look in the "
        "access log for calls that name another account, end those accounts' sessions and "
        "have their owners set a new password.",
        "id": "Hentikan fungsi ini, atau ubah kata sandi milik pemanggil saja, apa pun yang "
        "disebut alamatnya. Akun mana pun dapat mengambil alih akun lain: periksa log akses "
        "untuk pemanggilan yang menyebut akun lain, akhiri sesi akun-akun itu dan minta "
        "pemiliknya membuat kata sandi baru.",
    },
    "mit.object.permanent": {
        "en": "That the caller is signed in says who they are, not what is theirs. In the "
        "handler, load the object by its identifier AND its owner (the account of the "
        "session, never one read from the address or the body), and answer 404 when there "
        "is none — for reading, for writing and for removing alike. Do it in one place every "
        "handler goes through (a repository that always filters by owner, a policy layer), "
        "and add a test per function that calls it as a second account.",
        "id": "Bahwa pemanggil sudah masuk menunjukkan siapa dia, bukan apa miliknya. Di "
        "handler, muat objek berdasarkan pengenalnya DAN pemiliknya (akun dari sesi, bukan "
        "yang dibaca dari alamat atau badan permintaan), dan jawab 404 bila tidak ada — "
        "untuk membaca, menulis, maupun menghapus. Lakukan di satu tempat yang dilalui setiap "
        "handler (repository yang selalu menyaring berdasarkan pemilik, lapisan kebijakan), "
        "dan tambahkan pengujian per fungsi yang memanggilnya sebagai akun kedua.",
    },
    "mit.object.action": {
        "en": "Load the object by its identifier and the session's account at {path}.",
        "id": "Muat objek berdasarkan pengenalnya dan akun dari sesi di {path}.",
    },
    "mit.object.expect": {
        "en": "403 or 404 for an object of another account; 200 only for the caller's own.",
        "id": "403 atau 404 untuk objek milik akun lain; 200 hanya untuk milik pemanggil.",
    },
    "mit.object.expect_nobody": {
        "en": "401 with no session.",
        "id": "401 tanpa sesi.",
    },
    # ── Who is answered (app/scanning/access_matrix.py) ──────────────────────
    "mit.access.title": {
        "en": "Check who is asking at {path}, not only that somebody is",
        "id": "Periksa siapa yang meminta di {path}, bukan hanya bahwa ada yang meminta",
    },
    "mit.access.short": {
        "en": "Refuse the page to every account it is not for — at the application, or at "
        "the gateway until the application does. Look in the access log for requests to it "
        "by accounts that should not have had it.",
        "id": "Tolak halaman ini bagi setiap akun yang tidak berhak — di aplikasi, atau di "
        "gateway sampai aplikasi melakukannya. Periksa log akses untuk permintaan ke "
        "halaman ini oleh akun yang seharusnya tidak mendapatkannya.",
    },
    "mit.access.short_nobody": {
        "en": "Require a session for the page — at the application, or at the gateway until "
        "the application does. It was readable by anyone with its address: look in the "
        "access log for who asked, and treat what it shows as disclosed.",
        "id": "Wajibkan sesi untuk halaman ini — di aplikasi, atau di gateway sampai "
        "aplikasi melakukannya. Halaman ini dapat dibaca siapa pun yang tahu alamatnya: "
        "periksa log akses untuk melihat siapa yang meminta, dan anggap isinya sudah "
        "terungkap.",
    },
    "mit.access.permanent": {
        "en": "Hiding a link is not a check. On the server, for every request: is there a "
        "session, may this account's role do this, and does this object belong to this "
        "account. Put the check where every route passes through it (a middleware, a base "
        "controller, a policy layer) and deny by default, so that a new page is closed "
        "until someone opens it. Add a test per role that asks for the other roles' pages.",
        "id": "Menyembunyikan tautan bukanlah pemeriksaan. Di server, untuk setiap "
        "permintaan: adakah sesi, bolehkah peran akun ini melakukannya, dan apakah objek "
        "ini milik akun ini. Letakkan pemeriksaan di tempat yang dilalui setiap rute "
        "(middleware, controller dasar, lapisan kebijakan) dan tolak secara bawaan, "
        "sehingga halaman baru tertutup sampai seseorang membukanya. Tambahkan pengujian "
        "per peran yang meminta halaman peran lain.",
    },
    "mit.access.action": {
        "en": "Check the session, the role and the owner on the server for {path}.",
        "id": "Periksa sesi, peran, dan pemilik di server untuk {path}.",
    },
    "mit.access.expect": {
        "en": "403 or 404 (or a redirect to the login) for an account the page is not for.",
        "id": "403 atau 404 (atau pengalihan ke halaman masuk) bagi akun yang tidak berhak.",
    },
    "mit.access.expect_nobody": {
        "en": "401, 403 or a redirect to the login: not 200.",
        "id": "401, 403, atau pengalihan ke halaman masuk: bukan 200.",
    },
    "mit.openpages.title": {
        "en": "Decide which of the listed pages are public, and require a session for the rest",
        "id": "Tentukan halaman mana dalam daftar yang publik, dan wajibkan sesi untuk sisanya",
    },
    "mit.openpages.short": {
        "en": "Go through the list with someone who knows the application. A page meant for "
        "everyone needs nothing. For one that is not, require a session at the gateway "
        "until the application does, and look in the access log for who asked for it.",
        "id": "Telusuri daftar bersama orang yang mengenal aplikasinya. Halaman yang memang "
        "untuk semua orang tidak perlu apa-apa. Untuk yang bukan, wajibkan sesi di gateway "
        "sampai aplikasi melakukannya, dan periksa log akses untuk melihat siapa yang "
        "memintanya.",
    },
    "mit.openpages.permanent": {
        "en": "Hiding a link is not a check. Put the session check where every route passes "
        "through it and deny by default, and list the routes that are public on purpose in "
        "one place — so that a page is public because someone decided it, not because "
        "nobody closed it.",
        "id": "Menyembunyikan tautan bukanlah pemeriksaan. Letakkan pemeriksaan sesi di tempat "
        "yang dilewati setiap rute dan tolak secara bawaan, lalu daftarkan rute yang sengaja "
        "publik di satu tempat — agar sebuah halaman publik karena diputuskan demikian, "
        "bukan karena tidak ada yang menutupnya.",
    },
    "mit.openpages.action": {
        "en": "Confirm which listed pages are meant to be public; close the others.",
        "id": "Pastikan halaman mana dalam daftar yang memang publik; tutup yang lain.",
    },
    # ── Sessions (app/scanning/session_checks.py) ────────────────────────────
    "mit.sessionfix.title": {
        "en": "Issue a new session at sign-in",
        "id": "Terbitkan sesi baru saat masuk",
    },
    "mit.sessionfix.short": {
        "en": "Until the fix, shorten the life of sessions that are not signed in and bind "
        "a session to the address family and user agent it began with, so that a planted "
        "one is harder to use.",
        "id": "Sampai diperbaiki, perpendek masa hidup sesi yang belum masuk dan ikat sesi "
        "pada keluarga alamat dan user agent tempat ia dimulai, agar sesi yang ditanam "
        "lebih sulit dipakai.",
    },
    "mit.sessionfix.permanent": {
        "en": "When the credentials are accepted, throw the visitor's session away and make "
        "a new one with a new identifier (the framework's own call: regenerate, "
        "cycle_key, changeSessionId), then copy over only what is needed. Do the same "
        "whenever the rights of a session change — after the one-time code, on a role "
        "switch.",
        "id": "Saat kredensial diterima, buang sesi pengunjung dan buat sesi baru dengan "
        "pengenal baru (pemanggilan milik framework: regenerate, cycle_key, "
        "changeSessionId), lalu salin hanya yang diperlukan. Lakukan hal yang sama setiap "
        "kali hak sesi berubah — setelah kode sekali pakai, saat berganti peran.",
    },
    "mit.sessionfix.action": {
        "en": "Regenerate the session identifier ('{cookie}') when a visitor signs in.",
        "id": "Buat ulang pengenal sesi ('{cookie}') saat pengunjung masuk.",
    },
    "mit.sessionfix.expect": {
        "en": "Sign in with the cookie saved in before.txt: the session cookie afterwards "
        "has another value.",
        "id": "Masuk dengan cookie yang tersimpan di before.txt: cookie sesi sesudahnya "
        "bernilai lain.",
    },
    "mit.logout.title": {
        "en": "End the session on the server at logout",
        "id": "Akhiri sesi di server saat logout",
    },
    "mit.logout.short": {
        "en": "Until the fix, shorten how long a session lasts, so that one left standing "
        "by a logout ends soon by itself.",
        "id": "Sampai diperbaiki, perpendek masa berlaku sesi, agar sesi yang tertinggal "
        "setelah logout segera berakhir dengan sendirinya.",
    },
    "mit.logout.permanent": {
        "en": "Logging out must delete the session where the server keeps it — not only "
        "tell the browser to forget the cookie. For tokens that are not kept on the server, "
        "keep them short-lived and keep a list of the ones withdrawn until they expire; "
        "withdraw the refresh token too.",
        "id": "Logout harus menghapus sesi di tempat server menyimpannya — bukan hanya "
        "menyuruh peramban melupakan cookie. Untuk token yang tidak disimpan di server, "
        "buat berumur pendek dan simpan daftar token yang dicabut sampai kedaluwarsa; "
        "cabut juga refresh token.",
    },
    "mit.logout.action": {
        "en": "Invalidate the session server-side when a user logs out.",
        "id": "Batalkan sesi di sisi server saat pengguna logout.",
    },
    "mit.logout.expect": {
        "en": "401 or a redirect to the login: the copied session is no longer accepted.",
        "id": "401 atau pengalihan ke halaman masuk: sesi yang disalin tidak lagi diterima.",
    },
    "mit.codestep.title": {
        "en": "Do not sign anyone in before the one-time code",
        "id": "Jangan anggap masuk sebelum kode sekali pakai",
    },
    "mit.codestep.short": {
        "en": "The second factor is not protecting these accounts now: treat the password "
        "as their only protection until the fix, and watch for sign-ins that never reach "
        "the code step.",
        "id": "Faktor kedua saat ini tidak melindungi akun-akun ini: anggap kata sandi "
        "sebagai satu-satunya perlindungan sampai diperbaiki, dan pantau proses masuk yang "
        "tidak pernah mencapai langkah kode.",
    },
    "mit.codestep.permanent": {
        "en": "After the password, keep the session in a state of its own — password "
        "accepted, code pending — that no page but the code step accepts. Mark it signed "
        "in only when the code was verified, and issue a new session identifier at that "
        "moment. Check that state in the same place every route's session is checked.",
        "id": "Setelah kata sandi, simpan sesi dalam keadaan tersendiri — kata sandi "
        "diterima, kode menunggu — yang tidak diterima halaman mana pun selain langkah "
        "kode. Tandai sudah masuk hanya setelah kode diverifikasi, dan terbitkan pengenal "
        "sesi baru saat itu. Periksa keadaan itu di tempat yang sama dengan pemeriksaan "
        "sesi setiap rute.",
    },
    "mit.codestep.action": {
        "en": "Treat a session as signed in only after the one-time code was verified.",
        "id": "Anggap sesi sudah masuk hanya setelah kode sekali pakai diverifikasi.",
    },
    "mit.codestep.expect": {
        "en": "A redirect to the code step or to the login: not the signed-in page.",
        "id": "Pengalihan ke langkah kode atau ke halaman masuk: bukan halaman setelah masuk.",
    },
    "mit.flow.title": {
        "en": "Make {step} hold on the server what the flow's own pages hold in order",
        "id": "Buat {step} menegakkan di server apa yang ditegakkan halaman alur secara berurutan",
    },
    "mit.flow.short_skipped": {
        "en": "Until the fix, look through what the flow made — orders, transfers, "
        "approvals — for ones that never passed this step, and hold those back by hand.",
        "id": "Sampai diperbaiki, periksa apa yang dihasilkan alur — pesanan, transfer, "
        "persetujuan — untuk yang tidak pernah melewati langkah ini, dan tahan secara manual.",
    },
    "mit.flow.short_repeated": {
        "en": "Until the fix, look for the step having been taken more than once for one "
        "order or account, and take back what the extra ones gave.",
        "id": "Sampai diperbaiki, cari langkah yang dijalankan lebih dari sekali untuk satu "
        "pesanan atau akun, dan tarik kembali apa yang diberikan oleh yang berlebih.",
    },
    "mit.flow.short_raced": {
        "en": "Confirm it first in what the flow made: figures can differ for other "
        "reasons. Until the fix, limit this step to one request at a time per session at "
        "the proxy, and look for it applied twice within the same second.",
        "id": "Pastikan dulu pada apa yang dihasilkan alur: angka bisa berbeda karena sebab "
        "lain. Sampai diperbaiki, batasi langkah ini menjadi satu permintaan pada satu waktu "
        "per sesi di proxy, dan cari penerapan ganda dalam detik yang sama.",
    },
    "mit.flow.short_value": {
        "en": "Until the fix, compare what the flow made with what the application's own "
        "records say '{field}' should have been, and hold back what does not match.",
        "id": "Sampai diperbaiki, bandingkan apa yang dihasilkan alur dengan nilai '{field}' "
        "menurut catatan aplikasi sendiri, dan tahan yang tidak cocok.",
    },
    "mit.flow.permanent": {
        "en": "{permanent}",
        "id": "{permanent}",
    },
    "mit.flow.permanent_skipped": {
        "en": "Keep, on the server, where each order or session is in the flow, and let a "
        "step run only from the state the step before it leaves — paid before confirmed, "
        "approved before sent. Do not infer it from which page the request came from, a "
        "hidden field or a cookie the browser holds.",
        "id": "Simpan di server posisi setiap pesanan atau sesi dalam alur, dan izinkan "
        "sebuah langkah berjalan hanya dari keadaan yang ditinggalkan langkah sebelumnya — "
        "dibayar sebelum dikonfirmasi, disetujui sebelum dikirim. Jangan menyimpulkannya dari "
        "halaman asal permintaan, field tersembunyi, atau cookie yang dipegang peramban.",
    },
    "mit.flow.permanent_repeated": {
        "en": "Record that the step was done, against what it may be done once for (the "
        "order, the account, the voucher), in the same transaction that applies it, and "
        "refuse it when the record is there.",
        "id": "Catat bahwa langkah itu sudah dilakukan, terhadap hal yang hanya boleh "
        "dikenai sekali (pesanan, akun, voucher), dalam transaksi yang sama dengan "
        "penerapannya, dan tolak bila catatan itu sudah ada.",
    },
    "mit.flow.permanent_raced": {
        "en": "Make “was it done?” and “it is done now” one operation the database cannot "
        "split: a unique constraint on (what, for whom), a conditional update that changes "
        "the row only while it is unused, or a row lock held across both. A check in "
        "application code followed by a write is two operations.",
        "id": "Jadikan “sudah dilakukan?” dan “sekarang sudah” satu operasi yang tidak dapat "
        "dipisah basis data: batasan unik pada (apa, untuk siapa), pembaruan bersyarat yang "
        "mengubah baris hanya selama belum dipakai, atau kunci baris yang dipegang selama "
        "keduanya. Pemeriksaan di kode aplikasi yang disusul penulisan adalah dua operasi.",
    },
    "mit.flow.permanent_value": {
        "en": "Keep '{field}' on the server from the step that settled it — the price from "
        "the catalogue, the amount from the quote — and take it from there when the flow "
        "ends. A request that states it again is either ignored or refused when it differs; "
        "it is never the source.",
        "id": "Simpan '{field}' di server sejak langkah yang menetapkannya — harga dari "
        "katalog, jumlah dari penawaran — dan ambil dari sana saat alur berakhir. Permintaan "
        "yang menyatakannya lagi diabaikan atau ditolak bila berbeda; permintaan itu tidak "
        "pernah menjadi sumbernya.",
    },
    "mit.flow.action": {
        "en": "Enforce the flow's order, its once-only steps and its settled values on "
        "the server, at {step}.",
        "id": "Tegakkan urutan alur, langkah sekali-saja, dan nilai yang sudah ditetapkan "
        "di server, pada {step}.",
    },
    "mit.flow.expect_skipped": {
        "en": "Run the flow again from Target → Flows. By hand: send the flow's last "
        "request in a session that has not passed this step — refused, or sent back to it.",
        "id": "Jalankan lagi alur dari Target → Flows. Secara manual: kirim permintaan "
        "terakhir alur dalam sesi yang belum melewati langkah ini — ditolak, atau "
        "dikembalikan ke langkah itu.",
    },
    "mit.flow.expect_repeated": {
        "en": "Sent a second time in the same session: refused, or taken with nothing "
        "applied — what it leads to shows the same figures as after the first.",
        "id": "Dikirim kedua kalinya dalam sesi yang sama: ditolak, atau diterima tanpa "
        "diterapkan — halaman tujuannya menampilkan angka yang sama seperti setelah yang "
        "pertama.",
    },
    "mit.flow.expect_raced": {
        "en": "Sent twice at the same instant (two terminals, or `curl … & curl … &`): one "
        "is applied, the other refused.",
        "id": "Dikirim dua kali pada saat yang sama (dua terminal, atau `curl … & curl … &`): "
        "satu diterapkan, yang lain ditolak.",
    },
    "mit.flow.expect_value": {
        "en": "With '{field}' changed: refused, or the flow ends with the figures it shows "
        "when '{field}' is not changed.",
        "id": "Dengan '{field}' diubah: ditolak, atau alur berakhir dengan angka yang sama "
        "seperti saat '{field}' tidak diubah.",
    },
    # ── A higher account's function (app/scanning/function_writes.py) ───────
    "mit.function.title": {
        "en": "Check the caller's role at {place}, not only that the caller is signed in",
        "id": "Periksa peran pemanggil di {place}, bukan hanya bahwa pemanggil sudah masuk",
    },
    "mit.function.short": {
        "en": "Refuse the function to every account whose role may not make accounts — at "
        "the application, or at the gateway until the application does. Look in the access "
        "log for calls to it from such accounts, and go through the accounts made since: "
        "remove each one nobody meant to make, and check the role of the rest.",
        "id": "Tolak fungsi ini untuk setiap akun yang perannya tidak boleh membuat akun — "
        "di aplikasi, atau di gateway sampai aplikasi melakukannya. Periksa log akses untuk "
        "pemanggilan oleh akun seperti itu, lalu periksa akun yang dibuat sejak itu: hapus "
        "yang tidak semestinya dibuat, dan periksa peran akun lainnya.",
    },
    "mit.function.short_remove": {
        "en": "Refuse the function to every account whose role may not remove accounts — "
        "at the application, or at the gateway until the application does. Look in the "
        "access log for removals by such accounts, and restore the accounts they removed.",
        "id": "Tolak fungsi ini untuk setiap akun yang perannya tidak boleh menghapus akun — "
        "di aplikasi, atau di gateway sampai aplikasi melakukannya. Periksa log akses untuk "
        "penghapusan oleh akun seperti itu, dan pulihkan akun yang mereka hapus.",
    },
    "mit.function.permanent": {
        "en": "That the caller is signed in says who they are, not what they may do. In "
        "every function that makes, changes or removes accounts, check the role of the "
        "session's account — never one read from the body, the address or the page — before "
        "anything else, in one place every such function goes through (a policy, a "
        "decorator, a middleware on the administration's routes), and refuse by default. "
        "Set the role of a new account from what the caller may give: no caller gives a "
        "role above its own, and a role named in the body is checked against that, not "
        "taken. Hiding the menu or the page protects nothing. Add a test per function that "
        "calls it as an ordinary account and with no session.",
        "id": "Bahwa pemanggil sudah masuk menunjukkan siapa dia, bukan apa yang boleh "
        "dilakukannya. Di setiap fungsi yang membuat, mengubah, atau menghapus akun, "
        "periksa peran akun dari sesi — bukan yang dibaca dari badan permintaan, alamat, "
        "atau halaman — sebelum hal lain, di satu tempat yang dilalui setiap fungsi seperti "
        "itu (kebijakan, dekorator, middleware pada rute administrasi), dan tolak secara "
        "bawaan. Tetapkan peran akun baru dari apa yang boleh diberikan pemanggil: tidak ada "
        "pemanggil yang memberi peran di atas perannya sendiri, dan peran yang disebut di "
        "badan permintaan diperiksa terhadap hal itu, bukan langsung diterima. Menyembunyikan "
        "menu atau halaman tidak melindungi apa pun. Tambahkan pengujian per fungsi yang "
        "memanggilnya sebagai akun biasa dan tanpa sesi.",
    },
    "mit.function.action": {
        "en": "Check the role of the session's account at {place}, and set a new account's "
        "role from what the caller may give.",
        "id": "Periksa peran akun dari sesi di {place}, dan tetapkan peran akun baru dari apa "
        "yang boleh diberikan pemanggil.",
    },
    "mit.function.expect_make": {
        "en": "403 (or 404) for an ordinary account; an administrator's call makes an "
        "account with no role above the administrator's own.",
        "id": "403 (atau 404) untuk akun biasa; panggilan administrator membuat akun tanpa "
        "peran di atas peran administrator itu sendiri.",
    },
    "mit.function.expect_raise": {
        "en": "403 (or 404) for an ordinary account, and the account holds the role it held "
        "when an administrator reads it.",
        "id": "403 (atau 404) untuk akun biasa, dan akun tetap memegang peran semula ketika "
        "administrator membacanya.",
    },
    "mit.function.expect_remove": {
        "en": "403 (or 404) for an ordinary account, and the account is still there when an "
        "administrator reads it.",
        "id": "403 (atau 404) untuk akun biasa, dan akun masih ada ketika administrator "
        "membacanya.",
    },
    "mit.function.expect_remove_nobody": {
        "en": "401 with no session, and the account is still there when an administrator reads it.",
        "id": "401 tanpa sesi, dan akun masih ada ketika administrator membacanya.",
    },
    "mit.properties.title": {
        "en": "Take only the properties {place} is meant to set",
        "id": "Terima hanya properti yang memang boleh diatur oleh {place}",
    },
    "mit.properties.short": {
        "en": "Until the fix, look through the objects this function writes for properties "
        "that changed without anyone meant to change them — what an account may do, what "
        "it is owed — and drop every property the function does not document at the "
        "gateway, by name.",
        "id": "Sampai diperbaiki, periksa objek yang ditulis fungsi ini untuk properti yang "
        "berubah tanpa ada yang semestinya mengubahnya — apa yang boleh dilakukan akun, apa "
        "haknya — dan buang setiap properti yang tidak didokumentasikan fungsi ini di "
        "gateway, berdasarkan nama.",
    },
    "mit.properties.permanent": {
        "en": "Do not fill an object from a request body. Read each property the function "
        "sets out of the body by name — an input type of its own, with those properties "
        "and no others — and refuse or ignore the rest. What an administrator may set and "
        "an ordinary account may not goes through a function of its own, which checks the "
        "caller. The same holds for the function that creates the object: a scan sends it "
        "a role only where an approved function can remove what it made (an account).",
        "id": "Jangan isi objek langsung dari badan permintaan. Baca setiap properti yang "
        "diatur fungsi dari badan berdasarkan nama — tipe masukan tersendiri, dengan "
        "properti itu dan tidak ada yang lain — dan tolak atau abaikan sisanya. Apa yang "
        "boleh diatur administrator dan tidak boleh diatur akun biasa harus melalui fungsi "
        "tersendiri yang memeriksa pemanggilnya. Hal yang sama berlaku untuk fungsi yang "
        "membuat objek: pemindaian mengirim peran kepadanya hanya bila fungsi yang "
        "disetujui dapat menghapus apa yang dibuatnya (akun).",
    },
    "mit.properties.action": {
        "en": "Bind request bodies to an allow-list of properties in {place}.",
        "id": "Ikat badan permintaan pada daftar properti yang diizinkan di {place}.",
    },
    "mit.properties.expect": {
        "en": "Refused (400 or 422), or taken with the property unchanged when the object "
        "is read again.",
        "id": "Ditolak (400 atau 422), atau diterima dengan properti tidak berubah ketika "
        "objek dibaca kembali.",
    },
    "mit.enumeration.title": {
        "en": "Answer alike whether or not the account exists",
        "id": "Jawab sama, baik akunnya ada maupun tidak",
    },
    "mit.enumeration.short_said": {
        "en": "Until the fix, limit how many sign-ins one address may try and watch for "
        "runs of failed sign-ins over many user names: that is what collecting names "
        "looks like.",
        "id": "Sampai diperbaiki, batasi jumlah percobaan masuk dari satu alamat dan pantau "
        "rentetan kegagalan masuk pada banyak nama pengguna: begitulah rupa pengumpulan "
        "nama.",
    },
    "mit.enumeration.short_timed": {
        "en": "Confirm it first: three measurements over a network are a lead. Time a few "
        "dozen wrong sign-ins for a name that exists and for one that does not, from "
        "close to the server, before changing anything.",
        "id": "Pastikan dulu: tiga pengukuran lewat jaringan hanyalah petunjuk. Ukur waktu "
        "beberapa puluh percobaan masuk yang salah untuk nama yang ada dan yang tidak ada, "
        "dari dekat server, sebelum mengubah apa pun.",
    },
    "mit.enumeration.short_reset": {
        "en": "Until the fix, limit how many resets one address may ask for, and put the "
        "form behind a challenge where it is asked often: each answer tells the asker "
        "whether a name is an account.",
        "id": "Sampai diperbaiki, batasi jumlah permintaan pengaturan ulang dari satu "
        "alamat, dan beri tantangan pada formulir bila sering diminta: setiap jawaban "
        "memberi tahu peminta apakah sebuah nama adalah akun.",
    },
    "mit.enumeration.permanent": {
        "en": "Give every failure the same answer — the same status, the same page or "
        "redirect, the same words (“wrong user name or password”; “if that account exists, "
        "a mail was sent”) — and say the rest only to the account's owner, by mail. Take "
        "the same time too: hash a password even when no account matched (against a fixed "
        "dummy hash), and send mail from a queue, not while the request waits. Check the "
        "registration form and the '{field}' field of every other form the same way.",
        "id": "Beri setiap kegagalan jawaban yang sama — status yang sama, halaman atau "
        "pengalihan yang sama, kata-kata yang sama (“nama pengguna atau kata sandi salah”; "
        "“jika akun itu ada, surel telah dikirim”) — dan sampaikan sisanya hanya kepada "
        "pemilik akun, lewat surel. Samakan juga waktunya: hitung hash kata sandi meskipun "
        "tidak ada akun yang cocok (terhadap hash tiruan yang tetap), dan kirim surel dari "
        "antrean, bukan saat permintaan menunggu. Periksa formulir pendaftaran dan kolom "
        "'{field}' pada setiap formulir lain dengan cara yang sama.",
    },
    "mit.enumeration.action": {
        "en": "Make the answer to a failed sign-in or reset the same for every name.",
        "id": "Samakan jawaban atas kegagalan masuk atau pengaturan ulang untuk setiap nama.",
    },
    "mit.enumeration.expect": {
        "en": "Sent once for a name that exists and once for one that does not: the same "
        "status, the same text and about the same time.",
        "id": "Dikirim sekali untuk nama yang ada dan sekali untuk yang tidak ada: status "
        "yang sama, teks yang sama, dan waktu yang kira-kira sama.",
    },
    "mit.codelimit.title": {
        "en": "Check the one-time code, and end the login after a few wrong ones",
        "id": "Periksa kode sekali pakai, dan akhiri proses masuk setelah beberapa kali salah",
    },
    "mit.codelimit.short_unlimited": {
        "en": "Until the fix, limit requests to the code step per session and per address "
        "at the proxy, and alert on logins that send more than a handful of codes.",
        "id": "Sampai diperbaiki, batasi permintaan ke langkah kode per sesi dan per alamat "
        "di proxy, dan beri peringatan untuk proses masuk yang mengirim lebih dari beberapa "
        "kode.",
    },
    "mit.codelimit.short_unchecked": {
        "en": "The second factor is not protecting these accounts now: treat the password "
        "as their only protection until the code is verified on the server.",
        "id": "Faktor kedua saat ini tidak melindungi akun-akun ini: anggap kata sandi "
        "sebagai satu-satunya perlindungan sampai kode diverifikasi di server.",
    },
    "mit.codelimit.permanent": {
        "en": "Verify the code on the server, against the account's own secret, and count "
        "the wrong ones with the half-signed-in session: after three to five, end that "
        "login so the password must be given again. Count failed logins per account as "
        "well, and slow the account down after a few — ending one login is no limit if "
        "the next begins at once. Take a code only once, and only within its own time "
        "window and the one before.",
        "id": "Verifikasi kode di server, terhadap rahasia milik akun itu sendiri, dan "
        "hitung kode yang salah pada sesi yang baru setengah masuk: setelah tiga sampai "
        "lima, akhiri proses masuk itu agar kata sandi harus diberikan lagi. Hitung juga "
        "proses masuk yang gagal per akun, dan perlambat akun setelah beberapa kali — "
        "mengakhiri satu proses masuk bukanlah batas bila yang berikutnya langsung dimulai. "
        "Terima sebuah kode hanya sekali, dan hanya dalam jendela waktunya sendiri serta "
        "yang sebelumnya.",
    },
    "mit.codelimit.action": {
        "en": "Verify one-time codes server-side and limit wrong attempts per login and "
        "per account.",
        "id": "Verifikasi kode sekali pakai di sisi server dan batasi percobaan salah per "
        "proses masuk dan per akun.",
    },
    "mit.codelimit.expect": {
        "en": "Sent six times in one login: refused each time, and by the sixth the login "
        "has ended (a redirect to the sign-in, or 429).",
        "id": "Dikirim enam kali dalam satu proses masuk: ditolak setiap kali, dan pada "
        "kali keenam proses masuk telah berakhir (pengalihan ke halaman masuk, atau 429).",
    },
    "mit.token.title": {
        "en": "Sign session tokens with a secret of your own, and let them expire",
        "id": "Tanda tangani token sesi dengan rahasia sendiri, dan beri masa berlaku",
    },
    "mit.token.short_unsigned": {
        "en": "Refuse tokens without a signature now (pin the accepted algorithms; never "
        "accept 'none'), and sign every new token. Every token in circulation can be "
        "rewritten by its holder: have everyone sign in again.",
        "id": "Tolak token tanpa tanda tangan sekarang (tetapkan algoritma yang diterima; "
        "jangan pernah menerima 'none'), dan tanda tangani setiap token baru. Setiap token "
        "yang beredar dapat ditulis ulang pemegangnya: minta semua orang masuk kembali.",
    },
    "mit.token.short_secret": {
        "en": "Replace the signing secret now with a long random one (32 bytes or more from "
        "the system's random source) and have everyone sign in again: every token signed "
        "with the old secret, and any forged with it, stops working.",
        "id": "Ganti rahasia penandatangan sekarang dengan yang panjang dan acak (32 byte "
        "atau lebih dari sumber acak sistem) dan minta semua orang masuk kembali: setiap "
        "token yang ditandatangani dengan rahasia lama, dan yang dipalsukan dengannya, "
        "berhenti berlaku.",
    },
    "mit.token.short_expiry": {
        "en": "Give new tokens an expiry (exp) of minutes to hours, and refuse tokens "
        "without one after a changeover period.",
        "id": "Beri token baru masa berlaku (exp) beberapa menit hingga jam, dan tolak "
        "token tanpa masa berlaku setelah masa peralihan.",
    },
    "mit.token.permanent": {
        "en": "Keep the signing key out of the code and its samples: generate it per "
        "environment, store it with the other secrets, rotate it. Accept only the "
        "algorithm you issue. Give every token an expiry and check it; pair a short-lived "
        "access token with a refresh token the server can withdraw. Verify the signature "
        "before reading any claim.",
        "id": "Jauhkan kunci penandatangan dari kode dan contohnya: buat per lingkungan, "
        "simpan bersama rahasia lain, rotasi berkala. Terima hanya algoritma yang Anda "
        "terbitkan. Beri setiap token masa berlaku dan periksa; pasangkan access token "
        "berumur pendek dengan refresh token yang dapat dicabut server. Verifikasi tanda "
        "tangan sebelum membaca klaim apa pun.",
    },
    "mit.token.action": {
        "en": "Use a strong signing secret, pin the algorithm, and set an expiry on tokens.",
        "id": "Gunakan rahasia penandatangan yang kuat, tetapkan algoritmanya, dan beri "
        "token masa berlaku.",
    },
    "mit.token.expect": {
        "en": "401: a token issued before the fix is no longer accepted.",
        "id": "401: token yang diterbitkan sebelum perbaikan tidak lagi diterima.",
    },
    # ── A token the server did not sign (app/scanning/token_attacks.py) ──────
    "mit.tokenverify.title": {
        "en": "Verify tokens with the server's own key and algorithm only",
        "id": "Verifikasi token hanya dengan kunci dan algoritma milik server",
    },
    "mit.tokenverify.short_confusion": {
        "en": "Refuse every token whose alg is not the one the server issues, now: with a "
        "key pair, that is the asymmetric algorithm and nothing else. Until that is "
        "deployed, treat every account as reachable by anyone who has read the published "
        "public key.",
        "id": "Tolak sekarang setiap token yang alg-nya bukan algoritma yang diterbitkan "
        "server: dengan pasangan kunci, itu algoritma asimetris dan tidak ada yang lain. "
        "Sampai itu diterapkan, anggap setiap akun dapat dijangkau siapa pun yang telah "
        "membaca kunci publik yang diterbitkan.",
    },
    "mit.tokenverify.short_kid": {
        "en": "Refuse a kid that is not exactly one of the server's own key names, now: no "
        "slash, no dot-dot, nothing looked up in a file system or a database by what the "
        "token says.",
        "id": "Tolak sekarang kid yang tidak persis salah satu nama kunci milik server: "
        "tanpa garis miring, tanpa titik-titik, tanpa pencarian di sistem berkas atau basis "
        "data berdasarkan isi token.",
    },
    "mit.tokenverify.short_jwk": {
        "en": "Ignore the jwk header of a token, now: a key that arrives with the token "
        "vouches for nothing. Have everyone sign in again once the fix is deployed.",
        "id": "Abaikan sekarang header jwk pada token: kunci yang datang bersama token tidak "
        "menjamin apa pun. Minta semua orang masuk kembali setelah perbaikan diterapkan.",
    },
    "mit.tokenverify.short_address": {
        "en": "Stop fetching what jku and x5u name, now, or hold both to the issuer's one "
        "address. Confirm in the server's outbound logs what else has been fetched this way.",
        "id": "Hentikan sekarang pengambilan alamat yang disebut jku dan x5u, atau batasi "
        "keduanya ke satu alamat milik penerbit. Periksa di log keluar server apa lagi yang "
        "pernah diambil dengan cara ini.",
    },
    "mit.tokenverify.short_unchecked": {
        "en": "Refuse every token whose header is not exactly what the server issues, now, "
        "and check the signature of every token that is left. Until that is deployed, "
        "treat every account as reachable by anyone: such a token needs no key at all.",
        "id": "Tolak sekarang setiap token yang header-nya tidak persis seperti yang "
        "diterbitkan server, dan periksa tanda tangan setiap token yang tersisa. Sampai itu "
        "diterapkan, anggap setiap akun dapat dijangkau siapa pun: token seperti itu tidak "
        "memerlukan kunci sama sekali.",
    },
    "mit.tokenverify.short_empty": {
        "en": "Refuse every token that names HS256, now, where the server issues another "
        "algorithm; where it issues HS256, give it a long random secret and refuse to start "
        "without one. Have everyone sign in again once the fix is deployed.",
        "id": "Tolak sekarang setiap token yang menyebut HS256 bila server menerbitkan "
        "algoritma lain; bila server menerbitkan HS256, beri rahasia acak yang panjang dan "
        "tolak berjalan tanpanya. Minta semua orang masuk kembali setelah perbaikan "
        "diterapkan.",
    },
    "mit.tokenverify.short_expired": {
        "en": "Check exp on every request, now. The key that signed the expired token is "
        "known outside the server as well: replace it, and have everyone sign in again.",
        "id": "Periksa exp pada setiap permintaan, sekarang. Kunci yang menandatangani token "
        "kedaluwarsa itu juga diketahui di luar server: ganti kunci itu, dan minta semua "
        "orang masuk kembali.",
    },
    "mit.tokenverify.short_claims": {
        "en": "Fix how tokens are verified first — this finding is what that weakness is "
        "worth: any account, by writing its name into a token. Then replace the signing "
        "key, have everyone sign in again, and look in the access log for tokens whose "
        "header or key differs from what the server issues.",
        "id": "Perbaiki dulu cara token diverifikasi — temuan ini adalah nilai kelemahan "
        "itu: akun mana pun, dengan menuliskan namanya ke dalam token. Lalu ganti kunci "
        "penandatangan, minta semua orang masuk kembali, dan periksa log akses untuk token "
        "yang header atau kuncinya berbeda dari yang diterbitkan server.",
    },
    "mit.tokenverify.permanent": {
        "en": "Give the verifier one algorithm and one key set, both from the server's own "
        "configuration, and let nothing in a token choose either: not alg, not kid beyond a "
        "name on a fixed list, not jwk, jku or x5u. Use the library's call that takes the "
        "allowed algorithms as a parameter, and a separate key object for each kind of "
        "key, so that a public key can never be handed to an HMAC. Check exp, nbf, iss and "
        "aud in the same place. Add a test for each forged token of this report to the "
        "application's own suite.",
        "id": "Beri pemverifikasi satu algoritma dan satu himpunan kunci, keduanya dari "
        "konfigurasi server sendiri, dan jangan biarkan apa pun dalam token memilih "
        "keduanya: bukan alg, bukan kid selain nama pada daftar tetap, bukan jwk, jku, atau "
        "x5u. Gunakan pemanggilan pustaka yang menerima algoritma yang diizinkan sebagai "
        "parameter, dan objek kunci terpisah untuk tiap jenis kunci, agar kunci publik tidak "
        "pernah diberikan ke HMAC. Periksa exp, nbf, iss, dan aud di tempat yang sama. "
        "Tambahkan uji untuk setiap token palsu dalam laporan ini ke rangkaian uji aplikasi.",
    },
    "mit.tokenverify.action": {
        "en": "Pin the token algorithm and key on the server; ignore what a token says of "
        "its own verification.",
        "id": "Tetapkan algoritma dan kunci token di server; abaikan apa yang dikatakan "
        "token tentang verifikasinya sendiri.",
    },
    "mit.tokenverify.expect": {
        "en": "401: the forged token is refused, as a token with a random signature is.",
        "id": "401: token palsu ditolak, seperti token dengan tanda tangan acak.",
    },
    # ── Sessions that last (app/scanning/session_lifetime.py) ────────────────
    "mit.concurrent.title": {
        "en": "Show an account its open sessions, or decide that it has one",
        "id": "Tampilkan sesi terbuka kepada pemilik akun, atau tetapkan hanya satu sesi",
    },
    "mit.concurrent.short": {
        "en": "Nothing to do at once: this is information. Decide whether an account of "
        "this application may be signed in twice at the same time.",
        "id": "Tidak ada yang harus segera dilakukan: ini informasi. Putuskan apakah akun "
        "aplikasi ini boleh masuk di dua tempat pada waktu yang sama.",
    },
    "mit.concurrent.permanent": {
        "en": "Where an account is one person's: tell them of a new sign-in (a notice on the "
        "next page, a mail for a new device), list the open sessions with where and when "
        "each began, and let them end the others. Where the application handles money or "
        "records of other people, consider one session an account, or a second factor for "
        "a second session.",
        "id": "Bila satu akun milik satu orang: beri tahu mereka tentang proses masuk baru "
        "(pemberitahuan di halaman berikutnya, surel untuk perangkat baru), tampilkan daftar "
        "sesi terbuka beserta tempat dan waktu mulainya, dan izinkan mereka mengakhiri sesi "
        "lain. Bila aplikasi menangani uang atau data orang lain, pertimbangkan satu sesi "
        "per akun, atau faktor kedua untuk sesi kedua.",
    },
    "mit.concurrent.action": {
        "en": "Tell an account's owner of other open sessions and let them end those.",
        "id": "Beri tahu pemilik akun tentang sesi terbuka lain dan izinkan mereka mengakhirinya.",
    },
    "mit.concurrent.expect": {
        "en": "The page names the other session, or — where one session is the rule — a "
        "redirect to the login.",
        "id": "Halaman menyebut sesi lain, atau — bila aturannya satu sesi — pengalihan ke "
        "halaman masuk.",
    },
    "mit.sessionlife.title": {
        "en": "End a session when its time or its password has passed",
        "id": "Akhiri sesi ketika waktunya atau kata sandinya sudah lewat",
    },
    "mit.sessionlife.short_idle": {
        "en": "Set the session store's idle timeout now, to the time the application's own "
        "policy names, and end the sessions that are already older.",
        "id": "Atur sekarang batas waktu menganggur pada penyimpanan sesi, sesuai waktu yang "
        "disebut kebijakan aplikasi, dan akhiri sesi yang sudah lebih lama dari itu.",
    },
    "mit.sessionlife.short_password": {
        "en": "Until the fix, end every session of an account by hand when its owner "
        "reports that somebody else knows the password: changing the password does not do it.",
        "id": "Sampai diperbaiki, akhiri secara manual semua sesi sebuah akun ketika "
        "pemiliknya melaporkan orang lain mengetahui kata sandinya: mengganti kata sandi "
        "tidak melakukannya.",
    },
    "mit.sessionlife.permanent": {
        "en": "Keep, with each session on the server, when it was last used and when it "
        "began; refuse it after the idle time and after an absolute lifetime, and say so "
        "with a redirect to the login. When a password is changed or reset, end every "
        "other session of that account in the same transaction — and every refresh token — "
        "and issue the session that made the change a new identifier.",
        "id": "Simpan di server, bersama tiap sesi, kapan terakhir dipakai dan kapan "
        "dimulai; tolak sesi setelah batas menganggur dan setelah masa hidup mutlak, dan "
        "nyatakan itu dengan pengalihan ke halaman masuk. Saat kata sandi diganti atau "
        "direset, akhiri semua sesi lain akun itu dalam transaksi yang sama — juga setiap "
        "refresh token — dan beri sesi yang melakukan perubahan pengenal baru.",
    },
    "mit.sessionlife.action": {
        "en": "Expire idle sessions on the server, and end an account's other sessions when "
        "its password changes.",
        "id": "Akhiri sesi menganggur di server, dan akhiri sesi lain sebuah akun saat kata "
        "sandinya berubah.",
    },
    "mit.sessionlife.expect": {
        "en": "401 or a redirect to the login: the session has ended.",
        "id": "401 atau pengalihan ke halaman masuk: sesi telah berakhir.",
    },
    "mit.sessionid.title": {
        "en": "Make session identifiers random and meaningless",
        "id": "Buat pengenal sesi acak dan tanpa makna",
    },
    "mit.sessionid.short_predictable": {
        "en": "End every open session once the fix is deployed. Until then, watch for one "
        "address asking with many different session identifiers: that is somebody counting.",
        "id": "Akhiri semua sesi terbuka setelah perbaikan diterapkan. Sampai saat itu, "
        "pantau satu alamat yang meminta dengan banyak pengenal sesi berbeda: itu seseorang "
        "yang sedang menghitung.",
    },
    "mit.sessionid.short_holds": {
        "en": "Find out how the rest of the identifier is made. If it is a signature with a "
        "key of the server's, the name or the time in it gives little away; if it is not, "
        "treat the identifier as guessable and end the open sessions once it is replaced.",
        "id": "Cari tahu bagaimana sisa pengenal itu dibuat. Bila berupa tanda tangan dengan "
        "kunci server, nama atau waktu di dalamnya tidak banyak membocorkan; bila bukan, "
        "anggap pengenal itu dapat ditebak dan akhiri sesi terbuka setelah diganti.",
    },
    "mit.sessionid.permanent": {
        "en": "Let the framework make the identifier: at least 128 bits from the system's "
        "random source, encoded as text, with nothing in it — no counter, no time, no user "
        "name. Keep what the session is about on the server, under that identifier. Where "
        "a session must live in the cookie itself, sign it and encrypt it with keys of the "
        "server's.",
        "id": "Biarkan framework membuat pengenalnya: sedikitnya 128 bit dari sumber acak "
        "sistem, dikodekan sebagai teks, tanpa isi apa pun — tanpa pencacah, tanpa waktu, "
        "tanpa nama pengguna. Simpan isi sesi di server, di bawah pengenal itu. Bila sesi "
        "harus berada di dalam cookie, tanda tangani dan enkripsi dengan kunci server.",
    },
    "mit.sessionid.action": {
        "en": "Generate '{cookie}' from a cryptographic random source, with nothing encoded in it.",
        "id": "Buat '{cookie}' dari sumber acak kriptografis, tanpa apa pun yang dikodekan "
        "di dalamnya.",
    },
    "mit.sessionid.expect": {
        "en": "Run it a few times: the session cookie's values share no part and no order.",
        "id": "Jalankan beberapa kali: nilai cookie sesi tidak berbagi bagian maupun urutan.",
    },
    "mit.remember.title": {
        "en": "Make the remember-me cookie a random token the server looks up",
        "id": "Jadikan cookie ingat-saya token acak yang dicari server",
    },
    "mit.remember.short_password": {
        "en": "Stop setting this cookie now, and have every account that used the box "
        "change its password: the password has been on disk in every browser that ticked it.",
        "id": "Hentikan penyetelan cookie ini sekarang, dan minta setiap akun yang memakai "
        "kotak itu mengganti kata sandinya: kata sandi telah tersimpan di disk setiap "
        "peramban yang mencentangnya.",
    },
    "mit.remember.short_name": {
        "en": "Find out what the rest of the cookie is. If anyone who knows a user name "
        "could write it, withdraw the cookies in use and stop setting them until the fix.",
        "id": "Cari tahu apa sisa cookie itu. Bila siapa pun yang mengetahui nama pengguna "
        "dapat menulisnya, cabut cookie yang beredar dan hentikan penyetelannya sampai "
        "diperbaiki.",
    },
    "mit.remember.short_flags": {
        "en": "Set the cookie with the flags the session cookie has: a configuration change.",
        "id": "Setel cookie dengan flag yang dimiliki cookie sesi: perubahan konfigurasi.",
    },
    "mit.remember.permanent": {
        "en": "Issue a long random token, keep only its hash on the server beside the "
        "account and an expiry, and replace it each time it is used. Never put the user "
        "name, the password or anything made from them in it. Set it Secure, HttpOnly and "
        "SameSite like the session cookie, end it at logout and at a password change, and "
        "ask for the password again before anything sensitive in a session that began "
        "from it.",
        "id": "Terbitkan token acak yang panjang, simpan hanya hash-nya di server bersama "
        "akun dan masa berlakunya, dan ganti setiap kali dipakai. Jangan pernah memuat nama "
        "pengguna, kata sandi, atau apa pun yang dibuat darinya. Setel dengan Secure, "
        "HttpOnly, dan SameSite seperti cookie sesi, akhiri saat logout dan saat kata sandi "
        "diganti, dan minta kata sandi lagi sebelum tindakan sensitif dalam sesi yang "
        "dimulai darinya.",
    },
    "mit.remember.action": {
        "en": "Replace '{cookie}' with a random, server-side token that carries the session "
        "cookie's flags.",
        "id": "Ganti '{cookie}' dengan token acak sisi server yang membawa flag cookie sesi.",
    },
    "mit.remember.expect": {
        "en": "The cookie is a random value, with Secure, HttpOnly and SameSite.",
        "id": "Cookie berupa nilai acak, dengan Secure, HttpOnly, dan SameSite.",
    },
    # ── The sign-in's authorization request (app/scanning/signin_flow.py) ────
    "mit.oauthflow.title": {
        "en": "Use the authorization code flow with PKCE and a state",
        "id": "Gunakan alur kode otorisasi dengan PKCE dan state",
    },
    "mit.oauthflow.short_state": {
        "en": "Confirm it first: look at the request the application sends to start a "
        "sign-in. If it carries neither state nor code_challenge, add a state the "
        "application checks on return — a change in the client's configuration.",
        "id": "Pastikan dulu: lihat permintaan yang dikirim aplikasi untuk memulai proses "
        "masuk. Bila tidak membawa state maupun code_challenge, tambahkan state yang "
        "diperiksa aplikasi saat kembali — perubahan pada konfigurasi klien.",
    },
    "mit.oauthflow.short_implicit": {
        "en": "Confirm it first. Until the client is moved to the code flow, keep access "
        "tokens short-lived and make sure no page that receives one loads anything from "
        "another site.",
        "id": "Pastikan dulu. Sampai klien dipindahkan ke alur kode, buat access token "
        "berumur pendek dan pastikan tidak ada halaman penerimanya yang memuat apa pun dari "
        "situs lain.",
    },
    "mit.oauthflow.short_pkce": {
        "en": "Confirm it first: the client redeems its code from the browser. Switch PKCE "
        "on in the client library and require it for this client at the authorization "
        "server.",
        "id": "Pastikan dulu: klien menukarkan kodenya dari peramban. Aktifkan PKCE di "
        "pustaka klien dan wajibkan untuk klien ini di server otorisasi.",
    },
    "mit.oauthflow.permanent": {
        "en": "Follow the current best practice for OAuth 2 (RFC 9700): response_type=code "
        "only; a code_challenge with method S256 on every authorization request, required "
        "by the authorization server; a state bound to the browser's session and checked "
        "on return; exact redirect addresses. Let a maintained client library do it "
        "rather than code of the application's own.",
        "id": "Ikuti praktik terbaik OAuth 2 yang berlaku (RFC 9700): hanya "
        "response_type=code; code_challenge dengan metode S256 pada setiap permintaan "
        "otorisasi, diwajibkan oleh server otorisasi; state yang terikat pada sesi peramban "
        "dan diperiksa saat kembali; alamat pengalihan yang persis. Serahkan kepada pustaka "
        "klien yang terpelihara, bukan kode aplikasi sendiri.",
    },
    "mit.oauthflow.action": {
        "en": "Send state and a PKCE code_challenge with every authorization request, and "
        "ask for a code, not a token.",
        "id": "Kirim state dan code_challenge PKCE pada setiap permintaan otorisasi, dan "
        "minta kode, bukan token.",
    },
    "mit.oauthflow.expect_state": {
        "en": "The Location carries a state (and a code_challenge) that differs each time.",
        "id": "Location membawa state (dan code_challenge) yang berbeda setiap kali.",
    },
    "mit.oauthflow.expect_implicit": {
        "en": "The Location carries response_type=code.",
        "id": "Location membawa response_type=code.",
    },
    "mit.oauthflow.expect_pkce": {
        "en": "The Location carries code_challenge and code_challenge_method=S256.",
        "id": "Location membawa code_challenge dan code_challenge_method=S256.",
    },
    "mit.redirecturi.title": {
        "en": "Hold redirect_uri at {path} to the client's registered address, exactly",
        "id": "Batasi redirect_uri di {path} persis ke alamat klien yang terdaftar",
    },
    "mit.redirecturi.short": {
        "en": "Until the fix, look in the endpoint's log for authorization requests whose "
        "redirect_uri is not a registered one: each is a sign-in whose code may have gone "
        "elsewhere. End those accounts' sessions.",
        "id": "Sampai diperbaiki, periksa log endpoint untuk permintaan otorisasi dengan "
        "redirect_uri yang tidak terdaftar: tiap permintaan itu adalah proses masuk yang "
        "kodenya mungkin terkirim ke tempat lain. Akhiri sesi akun-akun tersebut.",
    },
    "mit.redirecturi.permanent": {
        "en": "Compare redirect_uri with each client's registered addresses as whole "
        "strings — scheme, host, port and path — and answer anything else with an error "
        "page of the endpoint's own, never with a redirect. No prefix match, no wildcard, "
        "no comparison of the host alone. Register every address a client really uses.",
        "id": "Bandingkan redirect_uri dengan alamat terdaftar tiap klien sebagai string "
        "utuh — skema, host, port, dan path — dan jawab selain itu dengan halaman galat "
        "milik endpoint sendiri, jangan dengan pengalihan. Tanpa pencocokan awalan, tanpa "
        "wildcard, tanpa membandingkan host saja. Daftarkan setiap alamat yang benar-benar "
        "dipakai klien.",
    },
    "mit.redirecturi.action": {
        "en": "Match redirect_uri exactly against the client's registered addresses.",
        "id": "Cocokkan redirect_uri secara persis dengan alamat terdaftar klien.",
    },
    "mit.redirecturi.expect": {
        "en": "No Location to example.org: an error page of the endpoint's own.",
        "id": "Tidak ada Location ke example.org: halaman galat milik endpoint sendiri.",
    },
    # ── A page under a name a cache keeps (app/scanning/cache_deception.py) ──
    "mit.cachedeception.title": {
        "en": "Answer only {path} itself with the page, and mark it private",
        "id": "Jawab hanya {path} itu sendiri dengan halamannya, dan tandai privat",
    },
    "mit.cachedeception.short_served": {
        "en": "Tell the cache now not to keep anything under this path — or to keep only "
        "what the application marks as public — and clear what it holds.",
        "id": "Perintahkan cache sekarang agar tidak menyimpan apa pun di bawah path ini — "
        "atau hanya yang ditandai publik oleh aplikasi — dan kosongkan isinya.",
    },
    "mit.cachedeception.short_lead": {
        "en": "Confirm it first: ask for the page under such a name through whatever sits "
        "in front of the application in production, signed in and then not. Until the fix, "
        "send Cache-Control: private, no-store with every page of an account.",
        "id": "Pastikan dulu: minta halaman dengan nama semacam itu melalui apa pun yang "
        "berada di depan aplikasi di produksi, dalam keadaan masuk lalu tidak. Sampai "
        "diperbaiki, kirim Cache-Control: private, no-store pada setiap halaman akun.",
    },
    "mit.cachedeception.permanent": {
        "en": "Two things, either of which ends it. In the application: answer an address "
        "it does not have with 404 — nothing after a page's own path, and no ';' "
        "parameters, may still reach the page — and send Cache-Control: private, no-store "
        "with everything that depends on who is signed in. At the cache: keep by the "
        "answer's Content-Type and Cache-Control, not by how an address ends.",
        "id": "Dua hal, yang masing-masing mengakhirinya. Di aplikasi: jawab alamat yang "
        "tidak dimilikinya dengan 404 — tidak boleh ada apa pun setelah path halaman, juga "
        "parameter ';', yang masih mencapai halaman itu — dan kirim Cache-Control: private, "
        "no-store pada semua yang bergantung pada siapa yang masuk. Di cache: simpan "
        "berdasarkan Content-Type dan Cache-Control jawaban, bukan berdasarkan akhiran "
        "alamat.",
    },
    "mit.cachedeception.action": {
        "en": "Return 404 for {path}/<anything> and send Cache-Control: private, no-store "
        "on account pages.",
        "id": "Kembalikan 404 untuk {path}/<apa pun> dan kirim Cache-Control: private, "
        "no-store pada halaman akun.",
    },
    "mit.cachedeception.expect": {
        "en": "404: an address the application does not have is not the page.",
        "id": "404: alamat yang tidak dimiliki aplikasi bukanlah halaman itu.",
    },
    # ── Sensitive file ───────────────────────────────────────────────────────
    "mit.file.title": {
        "en": "Take {path} off the web and rotate what it held",
        "id": "Cabut {path} dari web dan ganti rahasia di dalamnya",
    },
    "mit.file.short": {
        "en": "Block {path} at the web server or WAF now. Then rotate every credential, key "
        "and token the file contains: it was downloadable, so treat them as read.",
        "id": "Blokir {path} di web server atau WAF sekarang. Lalu ganti setiap kredensial, "
        "kunci, dan token dalam berkas itu: berkas dapat diunduh, jadi anggap sudah terbaca.",
    },
    "mit.file.permanent": {
        "en": "Remove the file from the deployed artifact and serve only a dedicated public "
        "directory. Deny dotfiles and backup extensions at the web server, and add a build "
        "check that fails when such files are packaged.",
        "id": "Hapus berkas dari artefak yang di-deploy dan sajikan hanya direktori publik "
        "khusus. Tolak dotfile dan ekstensi cadangan di web server, dan tambahkan pemeriksaan "
        "build yang gagal bila berkas semacam itu ikut terkemas.",
    },
    "mit.file.action": {
        "en": "Block {path} and rotate the secrets it exposed.",
        "id": "Blokir {path} dan ganti rahasia yang terekspos.",
    },
    "mit.file.expect": {
        "en": "403 or 404.",
        "id": "403 atau 404.",
    },
    # ── Directory listing ────────────────────────────────────────────────────
    "mit.dirlist.title": {
        "en": "Turn off directory listing for {path}",
        "id": "Matikan daftar direktori untuk {path}",
    },
    "mit.dirlist.short": {
        "en": "Disable auto-indexing at the web server (below), and review what the listing "
        "at {path} exposed.",
        "id": "Nonaktifkan auto-indexing di web server (di bawah), dan tinjau apa yang "
        "terekspos oleh daftar di {path}.",
    },
    "mit.dirlist.permanent": {
        "en": "Turn indexing off globally, not per directory, and serve static files from an "
        "explicit allowlist of paths. Move anything that is not meant to be public out of "
        "the web root.",
        "id": "Matikan indexing secara global, bukan per direktori, dan sajikan berkas statis "
        "dari allowlist path yang eksplisit. Pindahkan apa pun yang tidak dimaksudkan publik "
        "keluar dari web root.",
    },
    "mit.dirlist.action": {
        "en": "Disable directory auto-indexing on the web server.",
        "id": "Nonaktifkan auto-indexing direktori di web server.",
    },
    "mit.dirlist.expect": {
        "en": "0: the path answers 403/404 or an index page of your own, not a file list.",
        "id": "0: path menjawab 403/404 atau halaman indeks Anda sendiri, bukan daftar berkas.",
    },
    # ── Verbose errors ───────────────────────────────────────────────────────
    "mit.errors.title": {
        "en": "Return generic error pages",
        "id": "Kembalikan halaman galat generik",
    },
    "mit.errors.short": {
        "en": "Have the reverse proxy replace upstream 4xx/5xx bodies with a static error "
        "page, so stack traces stop reaching clients today.",
        "id": "Minta reverse proxy mengganti isi 4xx/5xx dari upstream dengan halaman galat "
        "statis, agar stack trace berhenti sampai ke klien hari ini.",
    },
    "mit.errors.permanent": {
        "en": "Turn debug mode off in production and add a catch-all error handler that "
        "returns an opaque message with a correlation ID. Log the full detail server-side "
        "under that ID.",
        "id": "Matikan mode debug di produksi dan tambahkan penangan galat menyeluruh yang "
        "mengembalikan pesan samar dengan ID korelasi. Catat detail lengkap di sisi server "
        "dengan ID tersebut.",
    },
    "mit.errors.action": {
        "en": "Disable debug output and return generic error pages.",
        "id": "Nonaktifkan keluaran debug dan kembalikan halaman galat generik.",
    },
    "mit.errors.expect": {
        "en": "A short generic error, with no stack trace, file path or framework name.",
        "id": "Galat generik singkat, tanpa stack trace, path berkas, atau nama framework.",
    },
    # ── TRACE ────────────────────────────────────────────────────────────────
    "mit.trace.title": {
        "en": "Disable the TRACE method",
        "id": "Nonaktifkan metode TRACE",
    },
    "mit.trace.short": {
        "en": "Reject TRACE and TRACK at the reverse proxy or WAF.",
        "id": "Tolak TRACE dan TRACK di reverse proxy atau WAF.",
    },
    "mit.trace.permanent": {
        "en": "Turn TRACE off in the web server configuration itself (below), so it stays "
        "off on every virtual host and after the proxy is bypassed.",
        "id": "Matikan TRACE di konfigurasi web server itu sendiri (di bawah), agar tetap "
        "mati di setiap virtual host dan saat proxy dilewati.",
    },
    "mit.trace.action": {
        "en": "Disable TRACE/TRACK on the web server.",
        "id": "Nonaktifkan TRACE/TRACK di web server.",
    },
    "mit.trace.expect": {
        "en": "405 or 501, and no echo of the request.",
        "id": "405 atau 501, dan permintaan tidak dipantulkan kembali.",
    },
    # ── State-changing methods advertised ────────────────────────────────────
    "mit.methods.title": {
        "en": "Allow only the methods this path needs",
        "id": "Izinkan hanya metode yang dibutuhkan path ini",
    },
    "mit.methods.short": {
        "en": "First confirm whether the advertised methods are really accepted: send one "
        "with a harmless body to a test path. An API endpoint that needs them and checks "
        "authorization is fine and this can be closed as expected.",
        "id": "Pastikan dulu apakah metode yang diiklankan benar-benar diterima: kirim satu "
        "dengan isi yang tidak berbahaya ke path uji. Endpoint API yang membutuhkannya dan "
        "memeriksa otorisasi tidak bermasalah, dan temuan ini dapat ditutup sebagai wajar.",
    },
    "mit.methods.permanent": {
        "en": "On static sites and web roots, limit the web server to GET, HEAD and POST "
        "(below) and disable WebDAV. On APIs, register only the methods each route "
        "implements and require authorization on every state-changing one.",
        "id": "Pada situs statis dan web root, batasi web server ke GET, HEAD, dan POST (di "
        "bawah) dan nonaktifkan WebDAV. Pada API, daftarkan hanya metode yang "
        "diimplementasikan tiap rute dan wajibkan otorisasi pada setiap metode pengubah "
        "state.",
    },
    "mit.methods.action": {
        "en": "Restrict allowed HTTP methods to those the application uses.",
        "id": "Batasi metode HTTP yang diizinkan hanya yang dipakai aplikasi.",
    },
    "mit.methods.expect": {
        "en": "An Allow header listing only the methods you use.",
        "id": "Header Allow yang hanya memuat metode yang Anda pakai.",
    },
    # ── Transport ────────────────────────────────────────────────────────────
    "mit.transport.title": {
        "en": "Redirect HTTP to HTTPS and send HSTS",
        "id": "Redirect HTTP ke HTTPS dan kirim HSTS",
    },
    "mit.transport.short": {
        "en": "Add a permanent redirect from port 80 to https:// at the web server, load "
        "balancer or CDN.",
        "id": "Tambahkan redirect permanen dari port 80 ke https:// di web server, load "
        "balancer, atau CDN.",
    },
    "mit.transport.short.cleartext": {
        "en": "Put the site behind TLS: terminate HTTPS at the web server, load balancer or "
        "CDN with a certificate for this host, then redirect port 80 to it.",
        "id": "Tempatkan situs di balik TLS: akhiri HTTPS di web server, load balancer, atau "
        "CDN dengan sertifikat untuk host ini, lalu redirect port 80 ke sana.",
    },
    "mit.transport.permanent": {
        "en": "Serve everything over HTTPS only, answer plain HTTP with a 301 to the same "
        "URL on https://, and send Strict-Transport-Security so browsers stop trying HTTP at "
        "all. Mark session cookies Secure, and register the target in RiftScope by its "
        "https:// address.",
        "id": "Sajikan semuanya hanya lewat HTTPS, jawab HTTP biasa dengan 301 ke URL yang "
        "sama di https://, dan kirim Strict-Transport-Security agar peramban berhenti mencoba "
        "HTTP. Tandai cookie sesi dengan Secure, dan daftarkan target di RiftScope dengan "
        "alamat https://-nya.",
    },
    "mit.transport.action": {
        "en": "Redirect all HTTP to HTTPS and enable HSTS.",
        "id": "Redirect semua HTTP ke HTTPS dan aktifkan HSTS.",
    },
    "mit.transport.expect": {
        "en": "301 (or 308) with a Location that starts with https://",
        "id": "301 (atau 308) dengan Location yang diawali https://",
    },
    # ── TLS certificate ──────────────────────────────────────────────────────
    "mit.cert.title.expiry": {
        "en": "Renew the TLS certificate for {host}",
        "id": "Perbarui sertifikat TLS untuk {host}",
    },
    "mit.cert.title.name": {
        "en": "Install a certificate that names {host}",
        "id": "Pasang sertifikat yang mencantumkan {host}",
    },
    "mit.cert.title.trust": {
        "en": "Serve {host} with a certificate from a trusted authority",
        "id": "Sajikan {host} dengan sertifikat dari otoritas tepercaya",
    },
    "mit.cert.title.signature": {
        "en": "Reissue the certificate for {host} with a SHA-256 signature",
        "id": "Terbitkan ulang sertifikat untuk {host} dengan tanda tangan SHA-256",
    },
    "mit.cert.short.expiry": {
        "en": "Issue a new certificate for {host} now and install it with its intermediate "
        "certificates; reload the web server or load balancer that terminates TLS. Check every "
        "node behind the load balancer, since an old certificate often survives on one of them.",
        "id": "Terbitkan sertifikat baru untuk {host} sekarang dan pasang bersama sertifikat "
        "perantaranya; muat ulang web server atau load balancer yang mengakhiri TLS. Periksa "
        "setiap node di belakang load balancer, karena sertifikat lama sering tertinggal di "
        "salah satunya.",
    },
    "mit.cert.short.name": {
        "en": "Reissue the certificate with {host} in its subjectAltName (add every name the "
        "site is reached by, or a wildcard for the parent domain) and install it on the "
        "endpoint that answers for {host}. If another site's certificate is being served, fix "
        "the virtual host or SNI mapping.",
        "id": "Terbitkan ulang sertifikat dengan {host} di subjectAltName (tambahkan setiap nama "
        "yang dipakai untuk mengakses situs, atau wildcard untuk domain induk) dan pasang pada "
        "endpoint yang melayani {host}. Jika yang tersaji adalah sertifikat situs lain, "
        "perbaiki pemetaan virtual host atau SNI.",
    },
    "mit.cert.short.trust": {
        "en": "Replace the self-signed or privately issued certificate with one from an "
        "authority your users' devices trust, and configure the server to send the "
        "intermediate certificates (the full chain). For an internal service on a private "
        "authority, distribute that authority's root to every client instead and record the "
        "decision.",
        "id": "Ganti sertifikat self-signed atau yang diterbitkan secara privat dengan "
        "sertifikat dari otoritas yang dipercaya perangkat pengguna, dan atur server agar "
        "mengirim sertifikat perantara (rantai lengkap). Untuk layanan internal dengan otoritas "
        "privat, distribusikan root otoritas tersebut ke setiap klien dan catat keputusannya.",
    },
    "mit.cert.short.signature": {
        "en": "Request a new certificate signed with SHA-256 or stronger from your certificate "
        "authority and replace the current one. If the weak signature is on an intermediate, "
        "switch to the authority's current chain.",
        "id": "Minta sertifikat baru yang ditandatangani dengan SHA-256 atau lebih kuat dari "
        "otoritas sertifikat Anda dan ganti yang sekarang. Jika tanda tangan lemah ada pada "
        "sertifikat perantara, beralihlah ke rantai terbaru otoritas tersebut.",
    },
    "mit.cert.permanent": {
        "en": "Automate issuance and renewal for {host} with an ACME client or your "
        "platform's managed certificates, so renewal never depends on someone remembering. "
        "Serve the full chain, use SHA-256 signatures and a 2048-bit RSA or P-256 key, and "
        "monitor the expiry date with an alert at 30 days. Keep an inventory of where each "
        "certificate is installed.",
        "id": "Otomatiskan penerbitan dan pembaruan untuk {host} dengan klien ACME atau "
        "sertifikat terkelola dari platform Anda, agar pembaruan tidak bergantung pada ingatan "
        "seseorang. Sajikan rantai lengkap, gunakan tanda tangan SHA-256 dan kunci RSA 2048-bit "
        "atau P-256, serta pantau tanggal kedaluwarsa dengan peringatan pada 30 hari. Simpan "
        "inventaris lokasi pemasangan setiap sertifikat.",
    },
    "mit.cert.action.expiry": {
        "en": "Renew the certificate for {host} and automate its renewal.",
        "id": "Perbarui sertifikat untuk {host} dan otomatiskan pembaruannya.",
    },
    "mit.cert.action.name": {
        "en": "Reissue the certificate so that it names {host}.",
        "id": "Terbitkan ulang sertifikat agar mencantumkan {host}.",
    },
    "mit.cert.action.trust": {
        "en": "Use a certificate from a trusted authority for {host} and serve the full chain.",
        "id": "Gunakan sertifikat dari otoritas tepercaya untuk {host} dan sajikan rantai lengkap.",
    },
    "mit.cert.action.signature": {
        "en": "Reissue the certificate for {host} with a SHA-256 signature.",
        "id": "Terbitkan ulang sertifikat untuk {host} dengan tanda tangan SHA-256.",
    },
    "mit.cert.expect.expiry": {
        "en": '"SSL certificate verify ok." and an expire date more than 30 days away.',
        "id": '"SSL certificate verify ok." dan tanggal kedaluwarsa lebih dari 30 hari lagi.',
    },
    "mit.cert.expect.name": {
        "en": '"SSL certificate verify ok." with no message that the certificate does not '
        "match {host}.",
        "id": '"SSL certificate verify ok." tanpa pesan bahwa sertifikat tidak cocok dengan '
        "{host}.",
    },
    "mit.cert.expect.trust": {
        "en": '"SSL certificate verify ok." and an issuer that is a public (or your '
        "organisation's distributed) authority, not the certificate's own subject.",
        "id": '"SSL certificate verify ok." dan penerbit berupa otoritas publik (atau '
        "otoritas organisasi Anda yang telah didistribusikan), bukan subjek sertifikat itu "
        "sendiri.",
    },
    "mit.cert.expect.signature": {
        "en": '"SSL certificate verify ok." and a signature algorithm that uses SHA-256 or '
        "stronger, not SHA-1 or MD5.",
        "id": '"SSL certificate verify ok." dan algoritma tanda tangan yang memakai SHA-256 '
        "atau lebih kuat, bukan SHA-1 atau MD5.",
    },
    # ── Legacy TLS versions ──────────────────────────────────────────────────
    "mit.legacytls.title": {
        "en": "Disable TLS {version}",
        "id": "Nonaktifkan TLS {version}",
    },
    "mit.legacytls.short": {
        "en": "Set the minimum protocol to TLS 1.2 on whatever terminates TLS for the site: "
        "the web server, load balancer or CDN (below). Check the access logs first for clients "
        "that still negotiate TLS {version}, and tell their owners.",
        "id": "Atur protokol minimum ke TLS 1.2 pada komponen yang mengakhiri TLS untuk situs: "
        "web server, load balancer, atau CDN (di bawah). Periksa dahulu log akses untuk klien "
        "yang masih memakai TLS {version}, dan beri tahu pemiliknya.",
    },
    "mit.legacytls.permanent": {
        "en": "Allow only TLS 1.2 and 1.3 everywhere, with modern cipher suites (AEAD, forward "
        "secrecy), and keep that in the configuration template every new host is built from. "
        "Send Strict-Transport-Security so browsers never fall back to plain HTTP.",
        "id": "Izinkan hanya TLS 1.2 dan 1.3 di semua tempat, dengan cipher suite modern (AEAD, "
        "forward secrecy), dan simpan pengaturan itu di templat konfigurasi yang dipakai setiap "
        "host baru. Kirim Strict-Transport-Security agar peramban tidak pernah kembali ke HTTP "
        "biasa.",
    },
    "mit.legacytls.action": {
        "en": "Disable TLS {version}; allow only TLS 1.2 and 1.3.",
        "id": "Nonaktifkan TLS {version}; izinkan hanya TLS 1.2 dan 1.3.",
    },
    # ── security.txt ─────────────────────────────────────────────────────────
    "mit.securitytxt.title": {
        "en": "Publish a security.txt",
        "id": "Terbitkan security.txt",
    },
    "mit.securitytxt.short": {
        "en": "Create /.well-known/security.txt (below) with a monitored contact address and "
        "an expiry date, and serve it over HTTPS as plain text.",
        "id": "Buat /.well-known/security.txt (di bawah) dengan alamat kontak yang dipantau dan "
        "tanggal kedaluwarsa, dan sajikan lewat HTTPS sebagai teks biasa.",
    },
    "mit.securitytxt.permanent": {
        "en": "Decide who receives vulnerability reports and how quickly they answer, write "
        "that down as a disclosure policy, and link it from security.txt. Put a reminder on "
        "the Expires date so the file is renewed, and deploy the same file on every site the "
        "organisation runs.",
        "id": "Tentukan siapa yang menerima laporan kerentanan dan seberapa cepat mereka "
        "menjawab, tuliskan sebagai kebijakan pengungkapan, dan tautkan dari security.txt. "
        "Pasang pengingat pada tanggal Expires agar berkas diperbarui, dan terapkan berkas yang "
        "sama di setiap situs yang dikelola organisasi.",
    },
    "mit.securitytxt.action": {
        "en": "Publish /.well-known/security.txt with a monitored security contact.",
        "id": "Terbitkan /.well-known/security.txt dengan kontak keamanan yang dipantau.",
    },
    "mit.securitytxt.expect": {
        "en": "A plain-text file with at least a Contact: line and an Expires: date in the future.",
        "id": "Berkas teks biasa dengan setidaknya baris Contact: dan tanggal Expires: di masa "
        "depan.",
    },
    # ── robots.txt ───────────────────────────────────────────────────────────
    "mit.robots.title": {
        "en": "Stop listing sensitive paths in robots.txt",
        "id": "Berhenti mencantumkan path sensitif di robots.txt",
    },
    "mit.robots.short": {
        "en": "Open each path the file names and confirm it demands authentication. Anything "
        "that answers without a login is exposed now, whatever robots.txt says: restrict it "
        "first.",
        "id": "Buka setiap path yang disebut berkas itu dan pastikan path tersebut meminta "
        "autentikasi. Apa pun yang menjawab tanpa login sudah terekspos sekarang, apa pun isi "
        "robots.txt: batasi itu terlebih dahulu.",
    },
    "mit.robots.permanent": {
        "en": "Protect private areas with authentication and authorization, not by asking "
        "crawlers to stay away. Remove their paths from robots.txt and keep them out of search "
        "results with an X-Robots-Tag: noindex header on their responses, which reveals "
        "nothing to someone reading the file.",
        "id": "Lindungi area privat dengan autentikasi dan otorisasi, bukan dengan meminta "
        "crawler menjauh. Hapus path-nya dari robots.txt dan cegah muncul di hasil pencarian "
        "dengan header X-Robots-Tag: noindex pada responsnya, yang tidak mengungkap apa pun "
        "kepada pembaca berkas.",
    },
    "mit.robots.action": {
        "en": "Remove sensitive paths from robots.txt and require authentication on them.",
        "id": "Hapus path sensitif dari robots.txt dan wajibkan autentikasi pada path tersebut.",
    },
    "mit.robots.expect": {
        "en": "No Disallow or Allow line naming an administrative, backup or internal path.",
        "id": "Tidak ada baris Disallow atau Allow yang menyebut path administratif, cadangan, "
        "atau internal.",
    },
    # ── Mixed content ────────────────────────────────────────────────────────
    "mit.mixed.title": {
        "en": "Load every resource over HTTPS",
        "id": "Muat setiap sumber daya lewat HTTPS",
    },
    "mit.mixed.short": {
        "en": "Send Content-Security-Policy: upgrade-insecure-requests so browsers fetch the "
        "http:// references over HTTPS today, provided the other host serves them there.",
        "id": "Kirim Content-Security-Policy: upgrade-insecure-requests agar peramban mengambil "
        "rujukan http:// lewat HTTPS hari ini, asalkan host lain menyajikannya di sana.",
    },
    "mit.mixed.permanent": {
        "en": "Change each http:// reference in templates, stylesheets and stored content to "
        "https:// (or host the file yourself), and point forms at HTTPS targets. Add a check to "
        "the build or a CSP report endpoint so a new insecure reference is caught before "
        "release.",
        "id": "Ubah setiap rujukan http:// di templat, stylesheet, dan konten tersimpan menjadi "
        "https:// (atau host sendiri berkasnya), dan arahkan formulir ke target HTTPS. "
        "Tambahkan pemeriksaan pada build atau endpoint laporan CSP agar rujukan tidak aman "
        "yang baru tertangkap sebelum rilis.",
    },
    "mit.mixed.action": {
        "en": "Reference all scripts, styles, frames, images and form targets over HTTPS.",
        "id": "Rujuk semua skrip, gaya, bingkai, gambar, dan target formulir lewat HTTPS.",
    },
    "mit.mixed.expect": {
        "en": "No output: the page no longer references anything over http://",
        "id": "Tanpa keluaran: halaman tidak lagi merujuk apa pun lewat http://",
    },
    # ── Subresource Integrity ────────────────────────────────────────────────
    "mit.sri.title": {
        "en": "Pin third-party scripts and styles with Subresource Integrity",
        "id": "Kunci skrip dan gaya pihak ketiga dengan Subresource Integrity",
    },
    "mit.sri.short": {
        "en": "Add integrity and crossorigin attributes to each cross-origin script and "
        "stylesheet tag, using the hash of the exact version you load (below). Load a fixed "
        "version, never a moving 'latest' URL.",
        "id": "Tambahkan atribut integrity dan crossorigin pada setiap tag skrip dan stylesheet "
        "lintas origin, memakai hash dari versi persis yang Anda muat (di bawah). Muat versi "
        "tetap, jangan URL 'latest' yang berubah-ubah.",
    },
    "mit.sri.permanent": {
        "en": "Generate the integrity hashes in the build so they stay in step with the "
        "dependency versions, or serve the files from your own origin. Scripts that change by "
        "design (tag managers, analytics) cannot be pinned: load as few as possible and "
        "restrict them with a Content-Security-Policy.",
        "id": "Hasilkan hash integrity pada proses build agar selaras dengan versi dependensi, "
        "atau sajikan berkas dari origin Anda sendiri. Skrip yang memang berubah (tag manager, "
        "analitik) tidak dapat dikunci: muat sesedikit mungkin dan batasi dengan "
        "Content-Security-Policy.",
    },
    "mit.sri.action": {
        "en": "Add integrity attributes to cross-origin scripts and stylesheets.",
        "id": "Tambahkan atribut integrity pada skrip dan stylesheet lintas origin.",
    },
    "mit.sri.expect": {
        "en": 'Every tag that loads from another origin carries an integrity="sha384-…" attribute.',
        "id": 'Setiap tag yang memuat dari origin lain membawa atribut integrity="sha384-…".',
    },
    # ── Caching of signed-in pages ───────────────────────────────────────────
    "mit.cache.title": {
        "en": "Send Cache-Control: no-store on signed-in pages",
        "id": "Kirim Cache-Control: no-store pada halaman setelah login",
    },
    "mit.cache.short": {
        "en": "Confirm the page shows account or personal data. If it does, add "
        "Cache-Control: no-store to it at the reverse proxy; if it is the same for everyone, "
        "close the finding as expected.",
        "id": "Pastikan halaman menampilkan data akun atau pribadi. Jika ya, tambahkan "
        "Cache-Control: no-store di reverse proxy; jika isinya sama untuk semua orang, tutup "
        "temuan sebagai wajar.",
    },
    "mit.cache.permanent": {
        "en": "Make no-store the default for every response behind the login (a middleware, "
        "below) and opt static assets out explicitly. Check that the CDN or proxy in front of "
        "the application does not cache responses that set or depend on a session cookie.",
        "id": "Jadikan no-store sebagai bawaan untuk setiap respons di balik login (middleware, "
        "di bawah) dan kecualikan aset statis secara eksplisit. Periksa bahwa CDN atau proxy di "
        "depan aplikasi tidak menyimpan respons yang menyetel atau bergantung pada cookie sesi.",
    },
    "mit.cache.action": {
        "en": "Send Cache-Control: no-store on pages that show signed-in data.",
        "id": "Kirim Cache-Control: no-store pada halaman yang menampilkan data setelah login.",
    },
    "mit.cache.expect": {
        "en": "Cache-Control: no-store (send your own session cookie in place of the placeholder).",
        "id": "Cache-Control: no-store (kirim cookie sesi Anda sendiri sebagai pengganti "
        "placeholder).",
    },
    # ── Exposed API documentation ────────────────────────────────────────────
    "mit.apidocs.title": {
        "en": "Restrict access to the API documentation at {path}",
        "id": "Batasi akses ke dokumentasi API di {path}",
    },
    "mit.apidocs.short": {
        "en": "Decide whether {path} is meant to be public. If not, block it at the reverse "
        "proxy or limit it to the office network or VPN (below).",
        "id": "Putuskan apakah {path} memang dimaksudkan publik. Jika tidak, blokir di reverse "
        "proxy atau batasi ke jaringan kantor atau VPN (di bawah).",
    },
    "mit.apidocs.permanent": {
        "en": "Switch the documentation endpoints off in the production configuration, or put "
        "them behind the same authentication as the API. For a public API, publish a reviewed "
        "description that leaves out internal and administrative endpoints, and make sure "
        "every documented endpoint enforces authorization on its own.",
        "id": "Matikan endpoint dokumentasi pada konfigurasi produksi, atau letakkan di balik "
        "autentikasi yang sama dengan API. Untuk API publik, terbitkan deskripsi yang telah "
        "ditinjau tanpa endpoint internal dan administratif, dan pastikan setiap endpoint yang "
        "didokumentasikan menegakkan otorisasinya sendiri.",
    },
    "mit.apidocs.action": {
        "en": "Disable or restrict the API documentation at {path} in production.",
        "id": "Nonaktifkan atau batasi dokumentasi API di {path} pada produksi.",
    },
    "mit.apidocs.expect": {
        "en": "401, 403 or 404 from outside the allowed network.",
        "id": "401, 403, atau 404 dari luar jaringan yang diizinkan.",
    },
    # ── GraphQL introspection ────────────────────────────────────────────────
    "mit.graphql.title": {
        "en": "Disable GraphQL introspection at {path}",
        "id": "Nonaktifkan introspeksi GraphQL di {path}",
    },
    "mit.graphql.short": {
        "en": "Turn introspection off in the GraphQL server's production settings (below), or "
        "reject queries containing __schema and __type at the gateway.",
        "id": "Matikan introspeksi pada pengaturan produksi server GraphQL (di bawah), atau "
        "tolak kueri yang memuat __schema dan __type di gateway.",
    },
    "mit.graphql.permanent": {
        "en": "Keep introspection for development and for authenticated internal tooling only. "
        "Hiding the schema is not access control: enforce authorization in every resolver, "
        "limit query depth and cost, and turn off field suggestions in error messages, which "
        "leak the schema a field at a time.",
        "id": "Sediakan introspeksi hanya untuk pengembangan dan perkakas internal yang "
        "terautentikasi. Menyembunyikan skema bukan kontrol akses: tegakkan otorisasi di setiap "
        "resolver, batasi kedalaman dan biaya kueri, dan matikan saran field pada pesan galat, "
        "yang membocorkan skema satu field demi satu.",
    },
    "mit.graphql.action": {
        "en": "Disable GraphQL introspection in production at {path}.",
        "id": "Nonaktifkan introspeksi GraphQL pada produksi di {path}.",
    },
    "mit.graphql.expect": {
        "en": "An error saying introspection is not allowed, with no __schema data in the "
        "response.",
        "id": "Galat yang menyatakan introspeksi tidak diizinkan, tanpa data __schema dalam "
        "respons.",
    },
    # ── JavaScript library with known vulnerabilities ────────────────────────
    "mit.jslib.expect": {
        "en": "The page loads a release of {component} that fixes {cves} (or no longer loads it).",
        "id": "Halaman memuat rilis {component} yang memperbaiki {cves} (atau tidak lagi "
        "memuatnya).",
    },
    # ── Credential in client-side code ───────────────────────────────────────
    "mit.clientsecret.title": {
        "en": "Revoke the {label} and keep it out of what the browser receives",
        "id": "Cabut {label} dan jauhkan dari apa yang diterima peramban",
    },
    "mit.clientsecret.short": {
        "en": "Treat it as published: revoke or rotate the {label} now, and look through its "
        "usage logs for calls you did not make. Taking it out of the next deployment does "
        "not un-publish it — caches and archives keep the old file.",
        "id": "Anggap sudah terpublikasi: cabut atau rotasi {label} sekarang, dan periksa log "
        "pemakaiannya untuk panggilan yang bukan dari Anda. Menghapusnya pada deployment "
        "berikutnya tidak membatalkan publikasinya — cache dan arsip menyimpan berkas lama.",
    },
    "mit.clientsecret.permanent": {
        "en": "Make the calls that need the credential from the server, and give the browser "
        "only what a visitor may hold: a session, or a short-lived token scoped to that "
        "user. A key that is public by design (maps, analytics) must be restricted to this "
        "site's origin and to its one API. Add a secret scan to the build so a credential in "
        "the bundle fails the release.",
        "id": "Lakukan panggilan yang memerlukan kredensial itu dari server, dan berikan "
        "kepada peramban hanya yang boleh dipegang pengunjung: sesi, atau token berumur "
        "pendek yang dibatasi untuk pengguna tersebut. Kunci yang memang publik (peta, "
        "analitik) harus dibatasi ke origin situs ini dan ke satu API-nya. Tambahkan "
        "pemindaian rahasia pada proses build agar kredensial di dalam bundle menggagalkan "
        "rilis.",
    },
    "mit.clientsecret.action": {
        "en": "Revoke the {label} and move its use to the server.",
        "id": "Cabut {label} dan pindahkan pemakaiannya ke server.",
    },
    "mit.clientsecret.expect": {
        "en": "0: the value is no longer in {path}.",
        "id": "0: nilainya tidak lagi ada di {path}.",
    },
    # ── Source map ───────────────────────────────────────────────────────────
    "mit.sourcemap.title": {
        "en": "Stop serving the source map at {path}",
        "id": "Hentikan penyajian source map di {path}",
    },
    "mit.sourcemap.short": {
        "en": "Deny *.map at the web server or CDN today. Read the map once yourself first: "
        "if the original source holds credentials or internal addresses, treat them as "
        "disclosed.",
        "id": "Tolak *.map di server web atau CDN hari ini. Baca dulu map itu sekali: jika "
        "kode sumber aslinya memuat kredensial atau alamat internal, anggap sudah terungkap.",
    },
    "mit.sourcemap.permanent": {
        "en": 'Build production bundles without public source maps ("hidden" source maps '
        "in webpack and Vite keep them for your error tracker without referencing them), "
        "upload the maps to the error-reporting service instead of the web root, and remove "
        "the sourceMappingURL comment from deployed files.",
        "id": 'Bangun bundle produksi tanpa source map publik (source map "hidden" pada '
        "webpack dan Vite tetap tersedia untuk pelacak galat tanpa dirujuk), unggah map ke "
        "layanan pelaporan galat alih-alih ke web root, dan hapus komentar sourceMappingURL "
        "dari berkas yang di-deploy.",
    },
    "mit.sourcemap.action": {
        "en": "Do not deploy source maps to the public site ({path}).",
        "id": "Jangan deploy source map ke situs publik ({path}).",
    },
    "mit.sourcemap.expect": {
        "en": "404 or 403.",
        "id": "404 atau 403.",
    },
    # ── Forwarded host header trusted ────────────────────────────────────────
    "mit.fwdhost.title": {
        "en": "Build links from a configured host name, not from X-Forwarded-Host",
        "id": "Susun tautan dari nama host yang dikonfigurasi, bukan dari X-Forwarded-Host",
    },
    "mit.fwdhost.short": {
        "en": "At the outermost proxy, overwrite X-Forwarded-Host (and Forwarded, X-Host, "
        "X-Forwarded-Server) with the real host on every request, so a value sent by a "
        "client never reaches the application. If a cache sits in front, purge it.",
        "id": "Di proxy terluar, timpa X-Forwarded-Host (serta Forwarded, X-Host, "
        "X-Forwarded-Server) dengan host yang sebenarnya pada setiap permintaan, sehingga "
        "nilai kiriman klien tidak pernah sampai ke aplikasi. Jika ada cache di depannya, "
        "kosongkan cache itu.",
    },
    "mit.fwdhost.permanent": {
        "en": "Configure the application's public URL explicitly and use it for every "
        "absolute link, redirect and e-mail (password reset above all). Where the framework "
        "must read forwarded headers, trust them only from your own proxy's addresses and "
        "check the host against an allowlist (ALLOWED_HOSTS, trusted proxies, "
        "ForwardedHeaders KnownProxies).",
        "id": "Konfigurasikan URL publik aplikasi secara eksplisit dan gunakan untuk setiap "
        "tautan absolut, redirect, dan surel (terutama reset kata sandi). Jika framework "
        "harus membaca header forwarded, percayai hanya dari alamat proxy Anda sendiri dan "
        "periksa host terhadap allowlist (ALLOWED_HOSTS, trusted proxies, ForwardedHeaders "
        "KnownProxies).",
    },
    "mit.fwdhost.action": {
        "en": "Ignore client-supplied forwarded-host headers; use a configured public URL.",
        "id": "Abaikan header forwarded-host kiriman klien; gunakan URL publik yang dikonfigurasi.",
    },
    "mit.fwdhost.expect": {
        "en": "0: the host sent in the header appears nowhere in the response.",
        "id": "0: host yang dikirim pada header tidak muncul di mana pun dalam respons.",
    },
    # ── Form without an anti-CSRF token ──────────────────────────────────────
    "mit.csrf.title": {
        "en": "Require an anti-CSRF token on every state-changing form",
        "id": "Wajibkan token anti-CSRF pada setiap formulir yang mengubah data",
    },
    "mit.csrf.short": {
        "en": "Set SameSite=Lax (or Strict) on the session cookie: browsers then leave it "
        "out of form posts made from other sites. Confirm first whether the request is "
        "really accepted from elsewhere — the token may travel in a header.",
        "id": "Setel SameSite=Lax (atau Strict) pada cookie sesi: peramban lalu tidak "
        "menyertakannya pada kiriman formulir dari situs lain. Pastikan dulu apakah "
        "permintaan itu memang diterima dari tempat lain — tokennya mungkin dikirim lewat "
        "header.",
    },
    "mit.csrf.permanent": {
        "en": "Switch on the framework's CSRF protection for every request that changes "
        "state: a per-session token in a hidden field (or a request header for script-made "
        "requests) that the server checks before acting. Keep state changes off GET, and "
        "ask for the password again before the most sensitive ones.",
        "id": "Aktifkan perlindungan CSRF bawaan framework untuk setiap permintaan yang "
        "mengubah data: token per sesi pada field tersembunyi (atau header permintaan untuk "
        "permintaan dari skrip) yang diperiksa server sebelum bertindak. Jangan lakukan "
        "perubahan data lewat GET, dan minta kata sandi lagi sebelum tindakan paling "
        "sensitif.",
    },
    "mit.csrf.action": {
        "en": "Add and verify an anti-CSRF token on state-changing forms.",
        "id": "Tambahkan dan verifikasi token anti-CSRF pada formulir yang mengubah data.",
    },
    "mit.csrf.expect": {
        "en": 'Every form with method="post" carries a hidden token field, and the server '
        "refuses the post without it.",
        "id": 'Setiap formulir dengan method="post" memuat field token tersembunyi, dan '
        "server menolak kiriman tanpa token itu.",
    },
    "mit.legacytls.expect": {
        "en": "curl fails with a protocol or handshake error (exit code 35). A curl built "
        "without TLS {version} fails for its own reason and proves nothing; use Retest then.",
        "id": "curl gagal dengan galat protokol atau handshake (kode keluar 35). curl yang "
        "dibangun tanpa TLS {version} gagal karena alasannya sendiri dan tidak membuktikan "
        "apa pun; gunakan Retest dalam hal itu.",
    },
    # ── An iOS app, from its IPA (app/ipa/analyzer.py): one block per rule ────
    "mit.ios.domain": {"en": "the domain", "id": "domain tersebut"},
    "mit.ios_ats_arbitrary_loads.title": {
        "en": "Switch App Transport Security back on",
        "id": "Aktifkan kembali App Transport Security",
    },
    "mit.ios_ats_arbitrary_loads.short": {
        "en": "Until the next build, make sure every address the app calls answers on HTTPS "
        "with TLS 1.2 or later, so that nothing depends on the exception.",
        "id": "Sampai build berikutnya, pastikan setiap alamat yang dipanggil aplikasi "
        "menjawab lewat HTTPS dengan TLS 1.2 atau lebih baru, agar tidak ada yang bergantung "
        "pada pengecualian itu.",
    },
    "mit.ios_ats_arbitrary_loads.permanent": {
        "en": "Remove NSAllowsArbitraryLoads from NSAppTransportSecurity in Info.plist. Where "
        "one server cannot do HTTPS yet, name that domain alone under NSExceptionDomains, and "
        "plan its removal.",
        "id": "Hapus NSAllowsArbitraryLoads dari NSAppTransportSecurity di Info.plist. Jika "
        "satu server belum dapat memakai HTTPS, sebutkan domain itu saja di bawah "
        "NSExceptionDomains, dan rencanakan penghapusannya.",
    },
    "mit.ios_ats_arbitrary_loads.action": {
        "en": "Remove NSAllowsArbitraryLoads from Info.plist",
        "id": "Hapus NSAllowsArbitraryLoads dari Info.plist",
    },
    "mit.ios_ats_arbitrary_loads.expect": {
        "en": "No NSAllowsArbitraryLoads key, or the key set to false.",
        "id": "Tidak ada kunci NSAllowsArbitraryLoads, atau kunci bernilai false.",
    },
    "mit.ios_ats_web_content.title": {
        "en": "Stop web views from loading over cleartext HTTP",
        "id": "Hentikan web view memuat lewat HTTP tanpa enkripsi",
    },
    "mit.ios_ats_web_content.short": {
        "en": "Until the next build, check that every page the app's web views open is "
        "served over HTTPS.",
        "id": "Sampai build berikutnya, periksa bahwa setiap halaman yang dibuka web view "
        "aplikasi disajikan lewat HTTPS.",
    },
    "mit.ios_ats_web_content.permanent": {
        "en": "Remove NSAllowsArbitraryLoadsInWebContent from Info.plist. Open pages the app "
        "does not control in SFSafariViewController rather than in the app's own web view.",
        "id": "Hapus NSAllowsArbitraryLoadsInWebContent dari Info.plist. Buka halaman yang "
        "tidak dikendalikan aplikasi di SFSafariViewController, bukan di web view aplikasi.",
    },
    "mit.ios_ats_web_content.action": {
        "en": "Remove NSAllowsArbitraryLoadsInWebContent from Info.plist",
        "id": "Hapus NSAllowsArbitraryLoadsInWebContent dari Info.plist",
    },
    "mit.ios_ats_web_content.expect": {
        "en": "No NSAllowsArbitraryLoadsInWebContent key, or the key set to false.",
        "id": "Tidak ada kunci NSAllowsArbitraryLoadsInWebContent, atau kunci bernilai false.",
    },
    "mit.ios_ats_exception.title": {
        "en": "Serve {name} over HTTPS and remove its cleartext exception",
        "id": "Sajikan {name} lewat HTTPS dan hapus pengecualian cleartext-nya",
    },
    "mit.ios_ats_exception.short": {
        "en": "Until the fix, treat everything the app sends to and takes from this domain "
        "as readable and changeable on the network: send no credentials or personal data "
        "there.",
        "id": "Sampai diperbaiki, anggap semua yang dikirim aplikasi ke dan diterima dari "
        "domain ini dapat dibaca dan diubah di jaringan: jangan kirim kredensial atau data "
        "pribadi ke sana.",
    },
    "mit.ios_ats_exception.permanent": {
        "en": "Give the server a valid certificate, call it by https://, and remove the "
        "domain's NSExceptionAllowsInsecureHTTPLoads entry from Info.plist.",
        "id": "Beri server sertifikat yang sah, panggil dengan https://, dan hapus entri "
        "NSExceptionAllowsInsecureHTTPLoads domain itu dari Info.plist.",
    },
    "mit.ios_ats_exception.action": {
        "en": "Remove the cleartext exception for {name}",
        "id": "Hapus pengecualian cleartext untuk {name}",
    },
    "mit.ios_ats_exception.expect": {
        "en": "No NSExceptionAllowsInsecureHTTPLoads under this domain.",
        "id": "Tidak ada NSExceptionAllowsInsecureHTTPLoads di bawah domain ini.",
    },
    "mit.ios_ats_min_tls.title": {
        "en": "Require TLS 1.2 or later for {name}",
        "id": "Wajibkan TLS 1.2 atau lebih baru untuk {name}",
    },
    "mit.ios_ats_min_tls.short": {
        "en": "Until the fix, find out whether the server already offers TLS 1.2: if it "
        "does, the exception is no longer needed and only widens what the app accepts.",
        "id": "Sampai diperbaiki, cari tahu apakah server sudah menawarkan TLS 1.2: jika "
        "sudah, pengecualian itu tidak lagi diperlukan dan hanya memperluas apa yang diterima "
        "aplikasi.",
    },
    "mit.ios_ats_min_tls.permanent": {
        "en": "Enable TLS 1.2 or 1.3 on the server and remove the domain's "
        "NSExceptionMinimumTLSVersion entry from Info.plist.",
        "id": "Aktifkan TLS 1.2 atau 1.3 di server dan hapus entri "
        "NSExceptionMinimumTLSVersion domain itu dari Info.plist.",
    },
    "mit.ios_ats_min_tls.action": {
        "en": "Remove the old-TLS exception for {name}",
        "id": "Hapus pengecualian TLS lama untuk {name}",
    },
    "mit.ios_ats_min_tls.expect": {
        "en": "No NSExceptionMinimumTLSVersion under this domain, or TLSv1.2 or later.",
        "id": "Tidak ada NSExceptionMinimumTLSVersion di bawah domain ini, atau TLSv1.2 ke atas.",
    },
    "mit.ios_url_scheme.title": {
        "en": "Treat what arrives through the app's URL scheme as untrusted",
        "id": "Perlakukan apa yang datang lewat skema URL aplikasi sebagai tidak tepercaya",
    },
    "mit.ios_url_scheme.short": {
        "en": "Until the fix, list what each link the scheme opens can do. A link must not "
        "start a payment, change a setting or carry a credential without the user confirming "
        "it in the app.",
        "id": "Sampai diperbaiki, daftarkan apa yang dapat dilakukan setiap tautan yang "
        "dibuka skema itu. Tautan tidak boleh memulai pembayaran, mengubah pengaturan, atau "
        "membawa kredensial tanpa konfirmasi pengguna di dalam aplikasi.",
    },
    "mit.ios_url_scheme.permanent": {
        "en": "Use Universal Links (associated domains) for links that carry anything "
        "sensitive: only the owner of the domain can claim them. Validate every parameter "
        "of the links the custom scheme still takes, and never return a login code or a "
        "token through it.",
        "id": "Gunakan Universal Links (associated domains) untuk tautan yang membawa hal "
        "sensitif: hanya pemilik domain yang dapat mengklaimnya. Validasi setiap parameter "
        "tautan yang masih diterima skema kustom, dan jangan pernah mengembalikan kode masuk "
        "atau token melaluinya.",
    },
    "mit.ios_url_scheme.action": {
        "en": "Move sensitive links to Universal Links and validate the rest",
        "id": "Pindahkan tautan sensitif ke Universal Links dan validasi sisanya",
    },
    "mit.ios_url_scheme.expect": {
        "en": "The schemes the app declares: each one is handled with its input validated.",
        "id": "Skema yang dideklarasikan aplikasi: masing-masing ditangani dengan masukan "
        "yang divalidasi.",
    },
    "mit.ios_file_sharing.title": {
        "en": "Keep only what the user may take out in the shared Documents folder",
        "id": "Simpan hanya apa yang boleh diambil pengguna di folder Documents bersama",
    },
    "mit.ios_file_sharing.short": {
        "en": "Until the next build, look at what the app writes to Documents on a test "
        "device: a database, a log or a token there can be copied off the phone.",
        "id": "Sampai build berikutnya, lihat apa yang ditulis aplikasi ke Documents pada "
        "perangkat uji: basis data, log, atau token di sana dapat disalin dari ponsel.",
    },
    "mit.ios_file_sharing.permanent": {
        "en": "Remove UIFileSharingEnabled and LSSupportsOpeningDocumentsInPlace unless the "
        "app is meant to share files. Keep everything else under Library/Application "
        "Support with a data-protection class, and credentials in the Keychain.",
        "id": "Hapus UIFileSharingEnabled dan LSSupportsOpeningDocumentsInPlace kecuali "
        "aplikasi memang untuk berbagi berkas. Simpan yang lain di Library/Application "
        "Support dengan kelas perlindungan data, dan kredensial di Keychain.",
    },
    "mit.ios_file_sharing.action": {
        "en": "Switch file sharing off, or move private files out of Documents",
        "id": "Matikan berbagi berkas, atau pindahkan berkas privat dari Documents",
    },
    "mit.ios_file_sharing.expect": {
        "en": "Neither key is present, or both are false.",
        "id": "Kedua kunci tidak ada, atau keduanya bernilai false.",
    },
    "mit.ios_min_os.title": {
        "en": "Raise the oldest iOS version the app runs on",
        "id": "Naikkan versi iOS tertua yang dapat menjalankan aplikasi",
    },
    "mit.ios_min_os.short": {
        "en": "Until the next build, find out from the app's own statistics how many users "
        "are on the old versions: that is the number raising the minimum would affect.",
        "id": "Sampai build berikutnya, cari tahu dari statistik aplikasi berapa pengguna "
        "yang memakai versi lama: itulah jumlah yang terdampak bila minimum dinaikkan.",
    },
    "mit.ios_min_os.permanent": {
        "en": "Set the deployment target (MinimumOSVersion) to a version Apple still gives "
        "security updates. A device that cannot be updated keeps flaws the app cannot "
        "work around.",
        "id": "Atur deployment target (MinimumOSVersion) ke versi yang masih diberi "
        "pembaruan keamanan oleh Apple. Perangkat yang tidak dapat diperbarui menyimpan "
        "celah yang tidak dapat diatasi aplikasi.",
    },
    "mit.ios_min_os.action": {
        "en": "Raise the deployment target to a supported iOS version",
        "id": "Naikkan deployment target ke versi iOS yang masih didukung",
    },
    "mit.ios_min_os.expect": {
        "en": "A MinimumOSVersion that Apple still updates.",
        "id": "MinimumOSVersion yang masih diperbarui Apple.",
    },
    "mit.ios_get_task_allow.title": {
        "en": "Ship a build that cannot be debugged",
        "id": "Rilis build yang tidak dapat di-debug",
    },
    "mit.ios_get_task_allow.short": {
        "en": "Check which build this is. A development build under test is expected to "
        "carry get-task-allow; the build handed to users or to a store must not.",
        "id": "Periksa build mana ini. Build pengembangan yang sedang diuji wajar membawa "
        "get-task-allow; build yang diserahkan ke pengguna atau ke toko tidak boleh.",
    },
    "mit.ios_get_task_allow.permanent": {
        "en": "Archive and export the release with a distribution profile (App Store, ad "
        "hoc or enterprise): Xcode then signs it without get-task-allow. Have the release "
        "pipeline refuse a build that carries it.",
        "id": "Arsipkan dan ekspor rilis dengan profil distribusi (App Store, ad hoc, atau "
        "enterprise): Xcode lalu menandatanganinya tanpa get-task-allow. Buat pipeline rilis "
        "menolak build yang membawanya.",
    },
    "mit.ios_get_task_allow.action": {
        "en": "Sign the release with a distribution profile",
        "id": "Tanda tangani rilis dengan profil distribusi",
    },
    "mit.ios_get_task_allow.expect": {
        "en": "No get-task-allow entitlement, or the entitlement set to false.",
        "id": "Tidak ada entitlement get-task-allow, atau entitlement bernilai false.",
    },
    "mit.ios_development_profile.title": {
        "en": "Test the build that users get, not a development build",
        "id": "Uji build yang diterima pengguna, bukan build pengembangan",
    },
    "mit.ios_development_profile.short": {
        "en": "Read this analysis as one of a development build: what it says about "
        "signing and debugging may not hold for the release.",
        "id": "Baca analisis ini sebagai analisis build pengembangan: apa yang dikatakannya "
        "tentang penandatanganan dan debugging mungkin tidak berlaku untuk rilis.",
    },
    "mit.ios_development_profile.permanent": {
        "en": "Export the release build with its distribution profile and upload that one "
        "for analysis, so that what is assessed is what is shipped.",
        "id": "Ekspor build rilis dengan profil distribusinya dan unggah build itu untuk "
        "dianalisis, agar yang dinilai adalah yang dirilis.",
    },
    "mit.ios_development_profile.action": {
        "en": "Upload the release build for analysis",
        "id": "Unggah build rilis untuk dianalisis",
    },
    "mit.ios_development_profile.expect": {
        "en": "A distribution profile: no ProvisionedDevices list with get-task-allow.",
        "id": "Profil distribusi: tidak ada daftar ProvisionedDevices dengan get-task-allow.",
    },
    "mit.ios_not_pie.title": {
        "en": "Build the executable as position-independent code",
        "id": "Bangun executable sebagai kode yang tidak bergantung posisi",
    },
    "mit.ios_not_pie.short": {
        "en": "There is nothing to do on a device. Plan the rebuild: without PIE the code "
        "loads at the same address every time, which makes a memory-corruption flaw far "
        "easier to exploit.",
        "id": "Tidak ada yang dapat dilakukan di perangkat. Rencanakan build ulang: tanpa "
        "PIE kode dimuat di alamat yang sama setiap kali, sehingga celah korupsi memori "
        "jauh lebih mudah dieksploitasi.",
    },
    "mit.ios_not_pie.permanent": {
        "en": "Set Generate Position-Dependent Executable to No (the default) for the "
        "target and remove -no_pie from Other Linker Flags, then rebuild.",
        "id": "Atur Generate Position-Dependent Executable ke No (bawaan) untuk target dan "
        "hapus -no_pie dari Other Linker Flags, lalu bangun ulang.",
    },
    "mit.ios_not_pie.action": {
        "en": "Rebuild without -no_pie",
        "id": "Bangun ulang tanpa -no_pie",
    },
    "mit.ios_not_pie.expect": {
        "en": "PIE among the flags of the Mach-O header.",
        "id": "PIE ada di antara flag header Mach-O.",
    },
    "mit.ios_stack_execution.title": {
        "en": "Build the executable without an executable stack",
        "id": "Bangun executable tanpa stack yang dapat dieksekusi",
    },
    "mit.ios_stack_execution.short": {
        "en": "There is nothing to do on a device. Plan the rebuild: an executable stack "
        "lets data an attacker placed there run as code.",
        "id": "Tidak ada yang dapat dilakukan di perangkat. Rencanakan build ulang: stack "
        "yang dapat dieksekusi membuat data yang ditaruh penyerang di sana berjalan sebagai "
        "kode.",
    },
    "mit.ios_stack_execution.permanent": {
        "en": "Remove -allow_stack_execute from Other Linker Flags and rebuild.",
        "id": "Hapus -allow_stack_execute dari Other Linker Flags dan bangun ulang.",
    },
    "mit.ios_stack_execution.action": {
        "en": "Rebuild without -allow_stack_execute",
        "id": "Bangun ulang tanpa -allow_stack_execute",
    },
    "mit.ios_stack_execution.expect": {
        "en": "No ALLOW_STACK_EXECUTION among the flags of the Mach-O header.",
        "id": "Tidak ada ALLOW_STACK_EXECUTION di antara flag header Mach-O.",
    },
    "mit.ios_no_stack_canary.title": {
        "en": "Build the executable with stack protection",
        "id": "Bangun executable dengan perlindungan stack",
    },
    "mit.ios_no_stack_canary.short": {
        "en": "There is nothing to do on a device. An app written wholly in Swift may have "
        "no C or Objective-C code that needs the check: confirm which this is before "
        "planning work.",
        "id": "Tidak ada yang dapat dilakukan di perangkat. Aplikasi yang seluruhnya ditulis "
        "dalam Swift mungkin tidak punya kode C atau Objective-C yang memerlukan pemeriksaan "
        "ini: pastikan dulu sebelum merencanakan pekerjaan.",
    },
    "mit.ios_no_stack_canary.permanent": {
        "en": "Compile the C, C++ and Objective-C sources with -fstack-protector-strong "
        "(Xcode's default; look for -fno-stack-protector in Other C Flags) and rebuild.",
        "id": "Kompilasi sumber C, C++, dan Objective-C dengan -fstack-protector-strong "
        "(bawaan Xcode; cari -fno-stack-protector di Other C Flags) dan bangun ulang.",
    },
    "mit.ios_no_stack_canary.action": {
        "en": "Rebuild with -fstack-protector-strong",
        "id": "Bangun ulang dengan -fstack-protector-strong",
    },
    "mit.ios_no_stack_canary.expect": {
        "en": "___stack_chk_fail and ___stack_chk_guard among the imported symbols.",
        "id": "___stack_chk_fail dan ___stack_chk_guard ada di antara simbol yang diimpor.",
    },
    "mit.ios_secret.title": {
        "en": "Revoke the credential shipped in the app and stop shipping it",
        "id": "Cabut kredensial yang ikut dalam aplikasi dan berhenti menyertakannya",
    },
    "mit.ios_secret.short": {
        "en": "Revoke or rotate the credential now: everyone who has the app has it, and a "
        "new build does not take it back from builds already installed. Then look in the "
        "service's logs for use that was not the app's.",
        "id": "Cabut atau ganti kredensial itu sekarang: setiap orang yang memiliki aplikasi "
        "memilikinya, dan build baru tidak menariknya kembali dari build yang sudah "
        "terpasang. Lalu periksa log layanan untuk pemakaian yang bukan dari aplikasi.",
    },
    "mit.ios_secret.permanent": {
        "en": "Keep the credential on a server the app calls with the user's own session, "
        "and let that server call the service. A key that must be in the app is to be one "
        "that is safe to publish: restricted to the bundle id and to what the app needs.",
        "id": "Simpan kredensial di server yang dipanggil aplikasi dengan sesi pengguna "
        "sendiri, dan biarkan server itu memanggil layanan. Kunci yang harus ada di aplikasi "
        "haruslah kunci yang aman dipublikasikan: dibatasi pada bundle id dan pada apa yang "
        "diperlukan aplikasi.",
    },
    "mit.ios_secret.action": {
        "en": "Revoke the credential and move it to the server",
        "id": "Cabut kredensial dan pindahkan ke server",
    },
    "mit.ios_secret.expect": {
        "en": "No match: the credential is no longer in the bundle.",
        "id": "Tidak ada yang cocok: kredensial tidak lagi ada di bundle.",
    },
}
