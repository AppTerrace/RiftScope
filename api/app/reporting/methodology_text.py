"""What the test cases of the coverage matrix are called, and what each leaves
for a person — in the report languages.

The identifier is what a reader looks up in the OWASP Web Security Testing
Guide (v4.2) or the OWASP API Security Top 10 (2023); the words are ours, not
the guide's, as app/compliance.py does for the standards it names.

``TITLES[id]`` is the case in a few words. ``LEFT[id]`` is what a scan does
not do for it and a person still has to — "" for a case the engine covers in
full. Both are ``{"en": …, "id": …}``; tests/test_methodology.py holds every
case of the catalog to both languages.
"""

from __future__ import annotations

AREAS: dict[str, dict[str, str]] = {
    "INFO": {"en": "Information gathering", "id": "Pengumpulan informasi"},
    "CONF": {
        "en": "Configuration and deployment",
        "id": "Konfigurasi dan penerapan",
    },
    "IDNT": {"en": "Identity management", "id": "Manajemen identitas"},
    "ATHN": {"en": "Authentication", "id": "Autentikasi"},
    "ATHZ": {"en": "Authorization", "id": "Otorisasi"},
    "SESS": {"en": "Session management", "id": "Manajemen sesi"},
    "INPV": {"en": "Input validation", "id": "Validasi masukan"},
    "ERRH": {"en": "Error handling", "id": "Penanganan kesalahan"},
    "CRYP": {"en": "Cryptography", "id": "Kriptografi"},
    "BUSL": {"en": "Business logic", "id": "Logika bisnis"},
    "CLNT": {"en": "Client side", "id": "Sisi klien"},
    "APIT": {"en": "API testing", "id": "Pengujian API"},
    "API": {"en": "API Security Top 10", "id": "API Security Top 10"},
}

STATUS: dict[str, dict[str, str]] = {
    "finding": {"en": "Finding", "id": "Temuan"},
    "tested": {"en": "Tested, nothing found", "id": "Diuji, tidak ada temuan"},
    "by_hand": {"en": "Tested by hand", "id": "Diuji secara manual"},
    "partly": {"en": "Partly tested", "id": "Diuji sebagian"},
    "incomplete": {"en": "Incomplete", "id": "Belum selesai"},
    "not_tested": {"en": "Not tested", "id": "Belum diuji"},
    "person": {"en": "Needs a person", "id": "Perlu diuji orang"},
    "not_applicable": {"en": "Not applicable", "id": "Tidak berlaku"},
}


def _t(en: str, id_: str) -> dict[str, str]:
    return {"en": en, "id": id_}


TITLES: dict[str, dict[str, str]] = {
    # ── Information gathering ────────────────────────────────────────────────
    "WSTG-INFO-01": _t(
        "What search engines already show of the site",
        "Apa yang sudah ditampilkan mesin pencari tentang situs",
    ),
    "WSTG-INFO-02": _t("Which web server answers", "Server web mana yang menjawab"),
    "WSTG-INFO-03": _t(
        "robots.txt, sitemap and other files for crawlers",
        "robots.txt, sitemap, dan berkas lain untuk perayap",
    ),
    "WSTG-INFO-04": _t(
        "Other applications on the same server",
        "Aplikasi lain pada server yang sama",
    ),
    "WSTG-INFO-05": _t(
        "Page source: comments, scripts and what they give away",
        "Sumber halaman: komentar, skrip, dan apa yang dibocorkannya",
    ),
    "WSTG-INFO-06": _t(
        "Where the application takes input",
        "Di mana aplikasi menerima masukan",
    ),
    "WSTG-INFO-07": _t(
        "The paths through the application",
        "Alur-alur di dalam aplikasi",
    ),
    "WSTG-INFO-08": _t(
        "Which framework the application is built on",
        "Kerangka kerja apa yang dipakai aplikasi",
    ),
    "WSTG-INFO-09": _t(
        "Which product the application is",
        "Produk apa aplikasi ini",
    ),
    "WSTG-INFO-10": _t(
        "The architecture around the application",
        "Arsitektur di sekitar aplikasi",
    ),
    # ── Configuration and deployment ─────────────────────────────────────────
    "WSTG-CONF-01": _t(
        "Network services around the application",
        "Layanan jaringan di sekitar aplikasi",
    ),
    "WSTG-CONF-02": _t(
        "Platform configuration: headers, defaults, known weaknesses",
        "Konfigurasi platform: header, bawaan, kelemahan yang dikenal",
    ),
    "WSTG-CONF-03": _t(
        "How file extensions are served",
        "Bagaimana ekstensi berkas disajikan",
    ),
    "WSTG-CONF-04": _t(
        "Backups and files nothing links to",
        "Cadangan dan berkas yang tidak ditautkan dari mana pun",
    ),
    "WSTG-CONF-05": _t(
        "Administration interfaces",
        "Antarmuka administrasi",
    ),
    "WSTG-CONF-06": _t("HTTP methods the server allows", "Metode HTTP yang diizinkan server"),
    "WSTG-CONF-07": _t("HTTP Strict Transport Security", "HTTP Strict Transport Security"),
    "WSTG-CONF-08": _t(
        "Cross-domain policy files",
        "Berkas kebijakan lintas domain",
    ),
    "WSTG-CONF-09": _t("File permissions on the server", "Izin berkas pada server"),
    "WSTG-CONF-10": _t("Subdomain takeover", "Pengambilalihan subdomain"),
    "WSTG-CONF-11": _t("Cloud storage", "Penyimpanan awan"),
    # ── Identity management ──────────────────────────────────────────────────
    "WSTG-IDNT-01": _t("Role definitions", "Definisi peran"),
    "WSTG-IDNT-02": _t("The registration process", "Proses pendaftaran"),
    "WSTG-IDNT-03": _t("How accounts are provisioned", "Bagaimana akun disediakan"),
    "WSTG-IDNT-04": _t(
        "Account enumeration and guessable user names",
        "Enumerasi akun dan nama pengguna yang mudah ditebak",
    ),
    "WSTG-IDNT-05": _t("User name policy", "Kebijakan nama pengguna"),
    # ── Authentication ───────────────────────────────────────────────────────
    "WSTG-ATHN-01": _t(
        "Credentials sent over an encrypted channel",
        "Kredensial dikirim melalui kanal terenkripsi",
    ),
    "WSTG-ATHN-02": _t("Default credentials", "Kredensial bawaan"),
    "WSTG-ATHN-03": _t(
        "Lock-out after repeated wrong sign-ins",
        "Penguncian setelah percobaan masuk yang salah berulang kali",
    ),
    "WSTG-ATHN-04": _t(
        "Getting past authentication",
        "Melewati autentikasi",
    ),
    "WSTG-ATHN-05": _t("Remembered passwords", "Kata sandi yang diingat"),
    "WSTG-ATHN-06": _t(
        "Signed-in pages kept by the browser's cache",
        "Halaman setelah masuk yang disimpan cache peramban",
    ),
    "WSTG-ATHN-07": _t("Password policy", "Kebijakan kata sandi"),
    "WSTG-ATHN-08": _t("Security questions", "Pertanyaan keamanan"),
    "WSTG-ATHN-09": _t(
        "Password change and reset",
        "Penggantian dan pengaturan ulang kata sandi",
    ),
    "WSTG-ATHN-10": _t(
        "Weaker sign-in through another channel",
        "Autentikasi yang lebih lemah melalui kanal lain",
    ),
    # ── Authorization ────────────────────────────────────────────────────────
    "WSTG-ATHZ-01": _t(
        "Path traversal and file inclusion",
        "Path traversal dan penyertaan berkas",
    ),
    "WSTG-ATHZ-02": _t("Getting past authorization", "Melewati otorisasi"),
    "WSTG-ATHZ-03": _t("Privilege escalation", "Eskalasi hak akses"),
    "WSTG-ATHZ-04": _t(
        "Another user's objects served by their number",
        "Objek pengguna lain disajikan berdasarkan nomornya",
    ),
    # ── Session management ───────────────────────────────────────────────────
    "WSTG-SESS-01": _t("How sessions are made and kept", "Bagaimana sesi dibuat dan dijaga"),
    "WSTG-SESS-02": _t("Cookie attributes", "Atribut cookie"),
    "WSTG-SESS-03": _t("Session fixation", "Fiksasi sesi"),
    "WSTG-SESS-04": _t(
        "Session identifiers exposed in transit or in caches",
        "Pengenal sesi yang terpapar saat transit atau di cache",
    ),
    "WSTG-SESS-05": _t("Cross-site request forgery", "Cross-site request forgery"),
    "WSTG-SESS-06": _t("Logout", "Keluar (logout)"),
    "WSTG-SESS-07": _t("Session timeout", "Batas waktu sesi"),
    "WSTG-SESS-08": _t("Session puzzling", "Session puzzling"),
    "WSTG-SESS-09": _t("Session hijacking", "Pembajakan sesi"),
    # ── Input validation ─────────────────────────────────────────────────────
    "WSTG-INPV-01": _t("Reflected cross-site scripting", "Cross-site scripting terpantul"),
    "WSTG-INPV-02": _t("Stored cross-site scripting", "Cross-site scripting tersimpan"),
    "WSTG-INPV-03": _t("HTTP verb tampering", "Manipulasi metode HTTP"),
    "WSTG-INPV-04": _t("HTTP parameter pollution", "Polusi parameter HTTP"),
    "WSTG-INPV-05": _t("SQL injection", "Injeksi SQL"),
    "WSTG-INPV-06": _t("LDAP injection", "Injeksi LDAP"),
    "WSTG-INPV-07": _t("XML injection", "Injeksi XML"),
    "WSTG-INPV-08": _t("Server-side include injection", "Injeksi server-side include"),
    "WSTG-INPV-09": _t("XPath injection", "Injeksi XPath"),
    "WSTG-INPV-10": _t("IMAP and SMTP injection", "Injeksi IMAP dan SMTP"),
    "WSTG-INPV-11": _t(
        "Code injection and file inclusion",
        "Injeksi kode dan penyertaan berkas",
    ),
    "WSTG-INPV-12": _t("Command injection", "Injeksi perintah"),
    "WSTG-INPV-13": _t("Format string injection", "Injeksi format string"),
    "WSTG-INPV-14": _t(
        "Incubated vulnerabilities",
        "Kerentanan yang ditanam untuk dipicu kemudian",
    ),
    "WSTG-INPV-15": _t(
        "HTTP response splitting and request smuggling",
        "HTTP response splitting dan request smuggling",
    ),
    "WSTG-INPV-16": _t(
        "Watching the requests the server receives",
        "Mengamati permintaan yang diterima server",
    ),
    "WSTG-INPV-17": _t("Host header injection", "Injeksi header Host"),
    "WSTG-INPV-18": _t("Server-side template injection", "Injeksi template sisi server"),
    "WSTG-INPV-19": _t("Server-side request forgery", "Server-side request forgery"),
    # ── Error handling ───────────────────────────────────────────────────────
    "WSTG-ERRH-01": _t(
        "Error messages that give away internals",
        "Pesan kesalahan yang membocorkan detail internal",
    ),
    "WSTG-ERRH-02": _t("Stack traces", "Stack trace"),
    # ── Cryptography ─────────────────────────────────────────────────────────
    "WSTG-CRYP-01": _t("Weak transport layer security", "Keamanan lapisan transport yang lemah"),
    "WSTG-CRYP-02": _t("Padding oracle", "Padding oracle"),
    "WSTG-CRYP-03": _t(
        "Sensitive information sent unencrypted",
        "Informasi sensitif dikirim tanpa enkripsi",
    ),
    "WSTG-CRYP-04": _t("Weak encryption", "Enkripsi yang lemah"),
    # ── Business logic ───────────────────────────────────────────────────────
    "WSTG-BUSL-01": _t(
        "The server checks the rules its pages state",
        "Server memeriksa aturan yang dinyatakan halamannya",
    ),
    "WSTG-BUSL-02": _t(
        "Requests a visitor is not meant to make",
        "Permintaan yang tidak semestinya dibuat pengunjung",
    ),
    "WSTG-BUSL-03": _t("Integrity checks", "Pemeriksaan integritas"),
    "WSTG-BUSL-04": _t("Process timing", "Waktu proses"),
    "WSTG-BUSL-05": _t(
        "How often a function can be used",
        "Seberapa sering suatu fungsi dapat digunakan",
    ),
    "WSTG-BUSL-06": _t(
        "Skipping a step of a workflow",
        "Melewati langkah dalam alur kerja",
    ),
    "WSTG-BUSL-07": _t(
        "Defences against misuse",
        "Pertahanan terhadap penyalahgunaan",
    ),
    "WSTG-BUSL-08": _t(
        "Upload of file types the application does not expect",
        "Unggah jenis berkas yang tidak diharapkan aplikasi",
    ),
    "WSTG-BUSL-09": _t("Upload of malicious files", "Unggah berkas berbahaya"),
    # ── Client side ──────────────────────────────────────────────────────────
    "WSTG-CLNT-01": _t("DOM-based cross-site scripting", "Cross-site scripting berbasis DOM"),
    "WSTG-CLNT-02": _t("JavaScript execution", "Eksekusi JavaScript"),
    "WSTG-CLNT-03": _t("HTML injection", "Injeksi HTML"),
    "WSTG-CLNT-04": _t("Client-side redirect", "Pengalihan di sisi klien"),
    "WSTG-CLNT-05": _t("CSS injection", "Injeksi CSS"),
    "WSTG-CLNT-06": _t(
        "Client-side resource manipulation",
        "Manipulasi sumber daya di sisi klien",
    ),
    "WSTG-CLNT-07": _t("Cross-origin resource sharing", "Cross-origin resource sharing"),
    "WSTG-CLNT-08": _t("Cross-site flashing", "Cross-site flashing"),
    "WSTG-CLNT-09": _t("Clickjacking", "Clickjacking"),
    "WSTG-CLNT-10": _t("WebSockets", "WebSocket"),
    "WSTG-CLNT-11": _t("Web messaging", "Web messaging"),
    "WSTG-CLNT-12": _t("Browser storage", "Penyimpanan peramban"),
    "WSTG-CLNT-13": _t("Cross-site script inclusion", "Cross-site script inclusion"),
    # ── API testing ──────────────────────────────────────────────────────────
    "WSTG-APIT-01": _t("GraphQL", "GraphQL"),
    # ── OWASP API Security Top 10 (2023) ─────────────────────────────────────
    "API1:2023": _t(
        "Objects of other accounts served to a caller",
        "Objek akun lain disajikan kepada pemanggil",
    ),
    "API2:2023": _t("Broken authentication", "Autentikasi yang rusak"),
    "API3:2023": _t(
        "Properties a caller may read or set and should not",
        "Properti yang dapat dibaca atau diubah pemanggil padahal tidak semestinya",
    ),
    "API4:2023": _t(
        "No limit on what a caller may consume",
        "Tidak ada batas atas apa yang boleh dipakai pemanggil",
    ),
    "API5:2023": _t(
        "Functions of a higher role answered to a lower one",
        "Fungsi peran lebih tinggi dijawab untuk peran lebih rendah",
    ),
    "API6:2023": _t(
        "Sensitive business flows open to automation",
        "Alur bisnis sensitif terbuka bagi otomasi",
    ),
    "API7:2023": _t("Server-side request forgery", "Server-side request forgery"),
    "API8:2023": _t("Security misconfiguration", "Salah konfigurasi keamanan"),
    "API9:2023": _t(
        "Versions and documentation left exposed",
        "Versi dan dokumentasi yang dibiarkan terbuka",
    ),
    "API10:2023": _t(
        "Trust in what other APIs answer",
        "Kepercayaan pada jawaban API lain",
    ),
}


LEFT: dict[str, dict[str, str]] = {
    "WSTG-INFO-01": _t(
        "Search the engines and code hosts for the site's names: nothing of this is asked "
        "of the target, so no scan does it.",
        "Cari nama-nama situs di mesin pencari dan hosting kode: tidak ada yang ditanyakan "
        "kepada target, jadi tidak ada pemindaian yang melakukannya.",
    ),
    "WSTG-INFO-04": _t(
        "Other host names on the same address, and applications under paths nothing links to.",
        "Nama host lain pada alamat yang sama, dan aplikasi di bawah path yang tidak "
        "ditautkan dari mana pun.",
    ),
    "WSTG-INFO-05": _t(
        "Read the comments and metadata of the pages themselves.",
        "Baca komentar dan metadata pada halaman itu sendiri.",
    ),
    "WSTG-INFO-06": _t(
        "Views that only appear after a click, and requests a script sends that the crawl "
        "did not see.",
        "Tampilan yang baru muncul setelah diklik, dan permintaan yang dikirim skrip yang "
        "tidak terlihat oleh perayapan.",
    ),
    "WSTG-INFO-07": _t(
        "Walk the application's workflows as each role: a crawl follows links, not purposes.",
        "Telusuri alur kerja aplikasi sebagai setiap peran: perayapan mengikuti tautan, "
        "bukan tujuan.",
    ),
    "WSTG-INFO-08": _t(
        "Frameworks that announce nothing in a header or a script's name.",
        "Kerangka kerja yang tidak menyebut dirinya di header atau nama skrip.",
    ),
    "WSTG-INFO-09": _t(
        "Products the template library has no template for.",
        "Produk yang tidak memiliki template di pustaka template.",
    ),
    "WSTG-INFO-10": _t(
        "Ask the owner, and read what the answers imply: proxies, firewalls, where data is kept.",
        "Tanyakan kepada pemilik, dan baca apa yang tersirat dari jawaban: proxy, firewall, "
        "tempat data disimpan.",
    ),
    "WSTG-CONF-01": _t(
        "UDP services, and whether an open service asks for a password: a scan opens a "
        "connection and reads what is said first.",
        "Layanan UDP, dan apakah layanan terbuka meminta kata sandi: pemindaian hanya membuka "
        "koneksi dan membaca apa yang pertama dikatakan.",
    ),
    "WSTG-CONF-02": _t(
        "Sample applications, debug switches and settings that show only on the server itself.",
        "Aplikasi contoh, sakelar debug, dan pengaturan yang hanya terlihat di server itu sendiri.",
    ),
    "WSTG-CONF-03": _t(
        "Extensions outside the probe list, and how an unknown one is handled.",
        "Ekstensi di luar daftar probe, dan bagaimana ekstensi yang tidak dikenal ditangani.",
    ),
    "WSTG-CONF-04": _t(
        "Names particular to this application: a scan asks for the paths on its list.",
        "Nama-nama khas aplikasi ini: pemindaian hanya meminta path yang ada di daftarnya.",
    ),
    "WSTG-CONF-05": _t(
        "Administration pages under names of the application's own, and on other ports.",
        "Halaman administrasi dengan nama khas aplikasi, dan pada port lain.",
    ),
    "WSTG-CONF-08": _t(
        "Look for crossdomain.xml and clientaccesspolicy.xml and read what they allow.",
        "Cari crossdomain.xml dan clientaccesspolicy.xml dan baca apa yang diizinkannya.",
    ),
    "WSTG-CONF-09": _t(
        "Needs access to the server: not something a request can show.",
        "Memerlukan akses ke server: bukan sesuatu yang dapat ditunjukkan oleh permintaan.",
    ),
    "WSTG-CONF-10": _t(
        "List the organisation's subdomains and check where each points.",
        "Daftar subdomain organisasi dan periksa ke mana masing-masing mengarah.",
    ),
    "WSTG-CONF-11": _t(
        "Find the storage buckets the application uses and ask each what it lets anyone read "
        "or write.",
        "Temukan bucket penyimpanan yang dipakai aplikasi dan periksa apa yang boleh dibaca "
        "atau ditulis siapa pun.",
    ),
    "WSTG-IDNT-01": _t(
        "Compare what each role is meant to do with what it can do.",
        "Bandingkan apa yang semestinya dilakukan setiap peran dengan apa yang dapat dilakukannya.",
    ),
    "WSTG-IDNT-02": _t(
        "Register as a person would: who may, with what identity, and what is checked.",
        "Mendaftar seperti orang biasa: siapa yang boleh, dengan identitas apa, dan apa yang "
        "diperiksa.",
    ),
    "WSTG-IDNT-03": _t(
        "Who can create, change and remove accounts, and whether that is checked.",
        "Siapa yang dapat membuat, mengubah, dan menghapus akun, dan apakah itu diperiksa.",
    ),
    "WSTG-IDNT-04": _t(
        "Registration, and any sign-in or reset form but the ones the target was set up "
        "with: a scan asks the sign-in it signs in with itself, and a reset form only where "
        "the target's settings name one. Time is measured three times, which is a lead and "
        "no more.",
        "Pendaftaran, serta formulir masuk atau pengaturan ulang selain yang dikonfigurasi "
        "pada target: pemindaian menguji proses masuk yang dipakainya sendiri, dan formulir "
        "pengaturan ulang hanya bila pengaturan target menyebutkannya. Waktu diukur tiga "
        "kali, yang hanya merupakan petunjuk.",
    ),
    "WSTG-IDNT-05": _t(
        "How user names are formed, and whether they can be guessed from one another.",
        "Bagaimana nama pengguna dibentuk, dan apakah dapat ditebak satu dari yang lain.",
    ),
    "WSTG-ATHN-01": _t(
        "Follow the sign-in itself: where the form posts, and every step after it.",
        "Ikuti proses masuk itu sendiri: ke mana formulir dikirim, dan setiap langkah sesudahnya.",
    ),
    "WSTG-ATHN-02": _t(
        "Credentials particular to the product in use: a scan tries a dozen common pairs.",
        "Kredensial khas produk yang digunakan: pemindaian mencoba selusin pasangan umum.",
    ),
    "WSTG-ATHN-03": _t(
        "How long a lock lasts and how it is lifted, and a limit that begins later than a "
        "scan goes: it sends three wrong passwords to one account and ten wrong one-time "
        "codes to one login.",
        "Berapa lama penguncian berlangsung dan bagaimana dibuka, serta batas yang baru "
        "berlaku setelah jumlah yang dikirim pemindaian: tiga kata sandi salah untuk satu "
        "akun dan sepuluh kode sekali pakai yang salah untuk satu proses masuk.",
    ),
    "WSTG-ATHN-04": _t(
        "Parameters and cookies that say who the caller is, and pages no account of the "
        "scan was shown: a scan asks without a session only for what one of its accounts "
        "was linked to.",
        "Parameter dan cookie yang menyatakan siapa pemanggilnya, serta halaman yang tidak "
        "ditampilkan kepada akun pemindaian mana pun: pemindaian hanya meminta tanpa sesi "
        "apa yang ditautkan bagi salah satu akunnya.",
    ),
    "WSTG-ATHN-05": _t(
        "How 'remember me' keeps a visitor signed in, and what it stores.",
        "Bagaimana 'ingat saya' menjaga pengunjung tetap masuk, dan apa yang disimpannya.",
    ),
    "WSTG-ATHN-07": _t(
        "Try weak passwords where one is set: a scan never sets a password.",
        "Coba kata sandi lemah di tempat kata sandi ditetapkan: pemindaian tidak pernah "
        "menetapkan kata sandi.",
    ),
    "WSTG-ATHN-08": _t(
        "Whether the questions can be guessed or looked up.",
        "Apakah pertanyaan dapat ditebak atau dicari jawabannya.",
    ),
    "WSTG-ATHN-09": _t(
        "Walk the change and reset flows: tokens, links, what the old password is asked for. "
        "A scan reads no mail: of a reset it sees only whether the form tells an account "
        "that exists from one that does not, which is the case of account enumeration.",
        "Telusuri alur penggantian dan pengaturan ulang: token, tautan, kapan kata sandi lama "
        "diminta. Pemindaian tidak membaca surel: dari pengaturan ulang ia hanya melihat "
        "apakah formulir membedakan akun yang ada dari yang tidak ada, yaitu kasus enumerasi "
        "akun.",
    ),
    "WSTG-ATHN-10": _t(
        "Mobile sites, apps, call centres and older interfaces that sign the same users in.",
        "Situs seluler, aplikasi, pusat panggilan, dan antarmuka lama yang memasukkan "
        "pengguna yang sama.",
    ),
    "WSTG-ATHZ-01": _t(
        "Parameters that name a file in a body or a cookie, and encodings a filter lets through.",
        "Parameter yang menyebut berkas di badan permintaan atau cookie, dan pengodean yang "
        "lolos dari filter.",
    ),
    "WSTG-ATHZ-02": _t(
        "Roles the scan was given no account for, and what a role may do rather than see: "
        "a scan asks, with GET, for the pages a higher account is linked to as each lower "
        "one, and sends no form as another role.",
        "Peran yang akunnya tidak diberikan kepada pemindaian, dan apa yang boleh dilakukan "
        "suatu peran, bukan hanya dilihatnya: pemindaian meminta, dengan GET, halaman yang "
        "ditautkan bagi akun lebih tinggi sebagai tiap akun di bawahnya, dan tidak mengirim "
        "formulir sebagai peran lain.",
    ),
    "WSTG-ATHZ-03": _t(
        "Whether a user can give themselves a higher role.",
        "Apakah pengguna dapat memberi dirinya peran yang lebih tinggi.",
    ),
    "WSTG-ATHZ-04": _t(
        "Objects named in forms and in requests a script sends, and objects neither account "
        "is linked to: a scan asks for the pages one account is shown as another of the "
        "same rank, and for the objects under approved API functions as another account "
        "and for neighbouring numbers.",
        "Objek yang disebut dalam formulir dan dalam permintaan yang dikirim skrip, serta "
        "objek yang tidak ditautkan bagi kedua akun: pemindaian meminta halaman yang "
        "ditampilkan kepada satu akun sebagai akun lain yang setingkat, serta objek di "
        "bawah fungsi API yang disetujui sebagai akun lain dan untuk nomor bertetangga.",
    ),
    "WSTG-SESS-01": _t(
        "How unpredictable the identifier is, and what it encodes: a scan reads a token's "
        "algorithm, its expiry and whether a well-known secret signs it, and judges no "
        "identifier's randomness.",
        "Seberapa sulit pengenal sesi ditebak, dan apa yang dikodekan di dalamnya: "
        "pemindaian membaca algoritma token, masa berlakunya, dan apakah token ditandatangani "
        "dengan rahasia yang umum dikenal, tetapi tidak menilai keacakan pengenal.",
    ),
    "WSTG-SESS-03": _t(
        "Whether an identifier an attacker chose is taken — one put into the address or "
        "set from another host: a scan sees whether signing in issues a new one.",
        "Apakah pengenal yang dipilih penyerang diterima — yang diletakkan di alamat atau "
        "ditetapkan dari host lain: pemindaian melihat apakah proses masuk menerbitkan "
        "pengenal baru.",
    ),
    "WSTG-SESS-04": _t(
        "Identifiers in addresses, in logs and in what a proxy keeps.",
        "Pengenal di alamat, di log, dan pada apa yang disimpan proxy.",
    ),
    "WSTG-SESS-05": _t(
        "Forms a plan of input tests did not include, and requests a page's script sends: "
        "a scan sends the planned forms without their token and as another site would.",
        "Formulir yang tidak termasuk dalam rencana uji masukan, dan permintaan yang dikirim "
        "skrip halaman: pemindaian mengirim formulir yang direncanakan tanpa tokennya dan "
        "seperti situs lain mengirimnya.",
    ),
    "WSTG-SESS-06": _t(
        "A logout that is a button or a script's request, and every other place the "
        "session lives (a refresh token, a second cookie): a scan follows a logout link "
        "with a session of its own and sends what it held once more.",
        "Logout berupa tombol atau permintaan skrip, dan setiap tempat lain sesi berada "
        "(refresh token, cookie kedua): pemindaian mengikuti tautan logout dengan sesinya "
        "sendiri lalu mengirim sekali lagi apa yang dipegangnya.",
    ),
    "WSTG-SESS-07": _t(
        "How long an idle session lasts: it takes waiting.",
        "Berapa lama sesi yang diam bertahan: perlu menunggu.",
    ),
    "WSTG-SESS-08": _t(
        "Whether one flow's session variable is trusted by another.",
        "Apakah variabel sesi satu alur dipercaya oleh alur lain.",
    ),
    "WSTG-SESS-09": _t(
        "Whether a stolen cookie is enough from another address or browser.",
        "Apakah cookie curian sudah cukup dari alamat atau peramban lain.",
    ),
    "WSTG-INPV-01": _t(
        "Inputs sent in a POST body, a header or a cookie, and contexts that need a click.",
        "Masukan yang dikirim di badan POST, header, atau cookie, dan konteks yang memerlukan "
        "klik.",
    ),
    "WSTG-INPV-02": _t(
        "Where a stored value is shown that the scan does not read: to other users, in an "
        "administrator's view, in e-mail. A scan reads the pages its crawl found.",
        "Di mana nilai tersimpan ditampilkan yang tidak dibaca pemindaian: kepada pengguna "
        "lain, di tampilan administrator, di surel. Pemindaian membaca halaman yang ditemukan "
        "perayapannya.",
    ),
    "WSTG-INPV-03": _t(
        "Ask protected pages with another method and see whether the check still holds.",
        "Minta halaman terlindungi dengan metode lain dan lihat apakah pemeriksaan tetap berlaku.",
    ),
    "WSTG-INPV-04": _t(
        "Which value each layer reads when a parameter comes twice: a scan sends it twice "
        "and reports only a failure.",
        "Nilai mana yang dibaca setiap lapisan saat parameter dikirim dua kali: pemindaian "
        "mengirimnya dua kali dan hanya melaporkan kegagalan.",
    ),
    "WSTG-INPV-05": _t(
        "Second-order injection, and inputs in headers, cookies and JSON bodies.",
        "Injeksi orde kedua, dan masukan di header, cookie, dan badan JSON.",
    ),
    "WSTG-INPV-06": _t(
        "Where the application searches a directory: filter characters in those inputs.",
        "Di tempat aplikasi mencari di direktori: karakter filter pada masukan tersebut.",
    ),
    "WSTG-INPV-07": _t(
        "Where the application takes XML: entities, external references, injected elements.",
        "Di tempat aplikasi menerima XML: entitas, referensi eksternal, elemen yang disisipkan.",
    ),
    "WSTG-INPV-08": _t(
        "Whether the server runs include directives written into a page.",
        "Apakah server menjalankan direktif include yang ditulis ke halaman.",
    ),
    "WSTG-INPV-09": _t(
        "Where the application queries XML data: quotes and conditions in those inputs.",
        "Di tempat aplikasi menanyakan data XML: tanda kutip dan kondisi pada masukan tersebut.",
    ),
    "WSTG-INPV-10": _t(
        "Where the application sends or reads mail: line breaks and commands in those inputs.",
        "Di tempat aplikasi mengirim atau membaca surel: baris baru dan perintah pada "
        "masukan tersebut.",
    ),
    "WSTG-INPV-11": _t(
        "Code in an input that is evaluated, and files included from another host.",
        "Kode pada masukan yang dievaluasi, dan berkas yang disertakan dari host lain.",
    ),
    "WSTG-INPV-12": _t(
        "Inputs in headers, cookies and JSON bodies; blind injection with no pause to measure.",
        "Masukan di header, cookie, dan badan JSON; injeksi buta tanpa jeda yang dapat diukur.",
    ),
    "WSTG-INPV-13": _t(
        "Format directives in inputs handled by native code.",
        "Direktif format pada masukan yang ditangani kode native.",
    ),
    "WSTG-INPV-14": _t(
        "What is planted now and triggered later, by another user or a scheduled job.",
        "Apa yang ditanam sekarang dan dipicu kemudian, oleh pengguna lain atau pekerjaan "
        "terjadwal.",
    ),
    "WSTG-INPV-15": _t(
        "Request smuggling between a proxy and the server behind it.",
        "Request smuggling antara proxy dan server di belakangnya.",
    ),
    "WSTG-INPV-16": _t(
        "Needs a view of the server's own traffic: done with the owner.",
        "Memerlukan pandangan atas lalu lintas server itu sendiri: dilakukan bersama pemilik.",
    ),
    "WSTG-INPV-19": _t(
        "Requests the server makes that never reach an address of ours: internal hosts, "
        "other schemes.",
        "Permintaan yang dibuat server tetapi tidak pernah mencapai alamat kami: host "
        "internal, skema lain.",
    ),
    "WSTG-CRYP-01": _t(
        "The cipher suites the server accepts: a scan reads the certificate and the old "
        "protocol versions.",
        "Cipher suite yang diterima server: pemindaian membaca sertifikat dan versi protokol lama.",
    ),
    "WSTG-CRYP-02": _t(
        "Encrypted values a visitor holds, changed a byte at a time.",
        "Nilai terenkripsi yang dipegang pengunjung, diubah satu byte setiap kali.",
    ),
    "WSTG-CRYP-03": _t(
        "Sensitive values in addresses and in what the application sends to others.",
        "Nilai sensitif di alamat dan pada apa yang dikirim aplikasi ke pihak lain.",
    ),
    "WSTG-CRYP-04": _t(
        "How the application encrypts and hashes what it keeps: read with the owner.",
        "Bagaimana aplikasi mengenkripsi dan melakukan hash atas apa yang disimpannya: dibaca "
        "bersama pemilik.",
    ),
    "WSTG-BUSL-01": _t(
        "Rules the page does not state: whether an amount, a date or a choice makes sense "
        "for the business.",
        "Aturan yang tidak dinyatakan halaman: apakah jumlah, tanggal, atau pilihan masuk "
        "akal bagi bisnis.",
    ),
    "WSTG-BUSL-02": _t(
        "Identifiers a visitor is not meant to choose, and what a script sends: a scan "
        "changes the hidden, read-only and disabled fields of the forms in its plan — and, "
        "in a flow recorded and reviewed for the target, the numbers its reviewer marked "
        "as settled by an earlier step (two of them, sent lowered, as zero and negative). "
        "Values that are not numbers, and flows nobody recorded, are a person's.",
        "Pengenal yang tidak semestinya dipilih pengunjung, dan apa yang dikirim skrip: "
        "pemindaian mengubah field tersembunyi, hanya-baca, dan nonaktif pada formulir "
        "dalam rencananya — dan, dalam alur yang direkam dan ditinjau untuk target, angka "
        "yang ditandai peninjaunya sebagai sudah ditetapkan langkah sebelumnya (dua di "
        "antaranya, dikirim lebih rendah, nol, dan negatif). Nilai yang bukan angka, dan "
        "alur yang tidak direkam siapa pun, tetap menjadi pekerjaan orang.",
    ),
    "WSTG-BUSL-03": _t(
        "Whether values the application relies on can be changed where they are kept.",
        "Apakah nilai yang diandalkan aplikasi dapat diubah di tempat penyimpanannya.",
    ),
    "WSTG-BUSL-04": _t(
        "What the time an answer takes gives away, and what can be done between two steps.",
        "Apa yang dibocorkan oleh lamanya jawaban, dan apa yang dapat dilakukan di antara "
        "dua langkah.",
    ),
    "WSTG-BUSL-05": _t(
        "Use a one-time function twice: a voucher, a vote, a transfer. A scan does it only "
        "for the steps a reviewer marked in a recorded flow — twice in a row, and twice at "
        "the same instant — and reads whether it was applied from the figures the step "
        "leads to: a step that shows none, a limit of more than one, and one that is "
        "counted for an account rather than an order are a person's.",
        "Gunakan fungsi sekali pakai dua kali: voucher, suara, transfer. Pemindaian "
        "melakukannya hanya untuk langkah yang ditandai peninjau dalam alur yang direkam — "
        "dua kali berturut-turut, dan dua kali pada saat yang sama — dan membaca apakah "
        "langkah itu diterapkan dari angka pada halaman tujuannya: langkah yang tidak "
        "menampilkan angka, batas yang lebih dari satu, dan yang dihitung per akun alih-alih "
        "per pesanan tetap menjadi pekerjaan orang.",
    ),
    "WSTG-BUSL-06": _t(
        "Skip, repeat or reorder the steps of a workflow. A scan leaves out the steps a "
        "reviewer marked in a recorded flow, one at a time (two a scan): reordering, a step "
        "whose answer a later one needs, and a flow whose requests are made by a page's "
        "script from something the engine cannot read are a person's.",
        "Lewati, ulangi, atau ubah urutan langkah dalam alur kerja. Pemindaian melewati "
        "langkah yang ditandai peninjau dalam alur yang direkam, satu per satu (dua per "
        "pemindaian): mengubah urutan, langkah yang jawabannya dibutuhkan langkah "
        "berikutnya, dan alur yang permintaannya dibuat skrip halaman dari sesuatu yang "
        "tidak dapat dibaca mesin tetap menjadi pekerjaan orang.",
    ),
    "WSTG-BUSL-07": _t(
        "Whether misuse is noticed and answered: beyond sign-in, a scan does not ask.",
        "Apakah penyalahgunaan diketahui dan ditanggapi: di luar proses masuk, pemindaian "
        "tidak menanyakannya.",
    ),
    "WSTG-BUSL-09": _t(
        "Files made to harm whoever opens them, and whether uploads are scanned.",
        "Berkas yang dibuat untuk merugikan pembukanya, dan apakah unggahan dipindai.",
    ),
    "WSTG-CLNT-01": _t(
        "Read how the page's scripts use the address, the fragment and stored values.",
        "Baca bagaimana skrip halaman memakai alamat, fragmen, dan nilai tersimpan.",
    ),
    "WSTG-CLNT-02": _t(
        "Inputs a script evaluates or writes into the page.",
        "Masukan yang dievaluasi skrip atau ditulis ke halaman.",
    ),
    "WSTG-CLNT-03": _t(
        "Markup written into the page by its own scripts.",
        "Markup yang ditulis ke halaman oleh skripnya sendiri.",
    ),
    "WSTG-CLNT-05": _t(
        "Inputs that reach a style sheet or a style attribute.",
        "Masukan yang sampai ke lembar gaya atau atribut style.",
    ),
    "WSTG-CLNT-06": _t(
        "Inputs that choose what a page loads: a script, a frame, an object.",
        "Masukan yang menentukan apa yang dimuat halaman: skrip, frame, objek.",
    ),
    "WSTG-CLNT-08": _t(
        "Applies only where the site still serves Flash files.",
        "Hanya berlaku jika situs masih menyajikan berkas Flash.",
    ),
    "WSTG-CLNT-09": _t(
        "Frame the page in a browser and see whether it can be used there: a scan reads the "
        "headers.",
        "Bingkai halaman di peramban dan lihat apakah dapat digunakan di sana: pemindaian "
        "membaca header.",
    ),
    "WSTG-CLNT-10": _t(
        "The application's WebSocket messages: origin check, authorization, input handling.",
        "Pesan WebSocket aplikasi: pemeriksaan asal, otorisasi, penanganan masukan.",
    ),
    "WSTG-CLNT-11": _t(
        "Message handlers that trust any sender.",
        "Penangan pesan yang memercayai pengirim mana pun.",
    ),
    "WSTG-CLNT-12": _t(
        "What the application keeps in local and session storage.",
        "Apa yang disimpan aplikasi di local storage dan session storage.",
    ),
    "WSTG-CLNT-13": _t(
        "Scripts that carry a signed-in user's data and can be loaded from another site.",
        "Skrip yang membawa data pengguna yang masuk dan dapat dimuat dari situs lain.",
    ),
    "WSTG-APIT-01": _t(
        "Mutations, query depth and cost, and authorization field by field.",
        "Mutasi, kedalaman dan biaya kueri, serta otorisasi field demi field.",
    ),
    "API1:2023": _t(
        "Objects no approved function lists, objects named in a body rather than in the "
        "address, and what a write by another account does that cannot be read back: a "
        "scan asks for an object of one account as another and as nobody and, with the "
        "destructive authorization and a second account, sends functions that write to "
        "one as the other.",
        "Objek yang tidak didaftar oleh fungsi mana pun yang disetujui, objek yang disebut "
        "di badan permintaan dan bukan di alamat, serta akibat penulisan oleh akun lain "
        "yang tidak dapat dibaca kembali: pemindaian meminta objek satu akun sebagai akun "
        "lain dan tanpa sesi dan, dengan otorisasi destruktif dan akun kedua, mengirim "
        "fungsi yang menulis ke objek itu sebagai akun lain.",
    ),
    "API2:2023": _t(
        "Token lifetime, refresh and reset flows, and how credentials may be recovered.",
        "Masa berlaku token, alur refresh dan reset, dan bagaimana kredensial dapat dipulihkan.",
    ),
    "API3:2023": _t(
        "Read what answers hold that the caller should not see, and send what a scan leaves "
        "alone: a property no object shows, a role or a state (a text of one word — the "
        "scan knows no other value it takes), a switch that is already on, and a function "
        "that creates (what it made could not be taken back). A scan changes up to three "
        "properties of up to six functions, and only those an earlier run noted.",
        "Baca apa yang ada di jawaban yang tidak semestinya dilihat pemanggil, dan kirim apa "
        "yang tidak disentuh pemindaian: properti yang tidak ditampilkan objek mana pun, "
        "peran atau status (teks satu kata — pemindaian tidak mengetahui nilai lain yang "
        "diterimanya), sakelar yang sudah menyala, dan fungsi yang membuat objek (yang "
        "dibuatnya tidak dapat ditarik kembali). Pemindaian mengubah hingga tiga properti "
        "dari hingga enam fungsi, dan hanya yang dicatat oleh pemindaian sebelumnya.",
    ),
    "API4:2023": _t(
        "Page sizes, upload sizes and how many calls a caller may make.",
        "Ukuran halaman, ukuran unggahan, dan berapa banyak panggilan yang boleh dibuat.",
    ),
    "API5:2023": _t(
        "Functions that act rather than serve an object, called as a lower role: a scan "
        "compares a signed-in caller with none, and asks for a higher account's objects "
        "as a lower one.",
        "Fungsi yang bertindak, bukan menyajikan objek, dipanggil sebagai peran lebih "
        "rendah: pemindaian membandingkan pemanggil yang masuk dengan yang tidak, dan "
        "meminta objek akun lebih tinggi sebagai akun lebih rendah.",
    ),
    "API6:2023": _t(
        "Which flows cost the business when automated: buying, booking, inviting — and "
        "whether anything slows a machine down in them. A scan tests the order and the "
        "repetition of one recorded flow's steps, not how many times a minute it may be "
        "run.",
        "Alur mana yang merugikan bisnis jika diotomasi: membeli, memesan, mengundang — dan "
        "apakah ada yang memperlambat mesin di dalamnya. Pemindaian menguji urutan dan "
        "pengulangan langkah satu alur yang direkam, bukan berapa kali per menit alur itu "
        "boleh dijalankan.",
    ),
    "API7:2023": _t(
        "Addresses handed over in a request body, and requests that never reach an address "
        "of ours.",
        "Alamat yang diserahkan di badan permintaan, dan permintaan yang tidak pernah "
        "mencapai alamat kami.",
    ),
    "API8:2023": _t(
        "Settings that show only on the server or the gateway in front of it.",
        "Pengaturan yang hanya terlihat di server atau gateway di depannya.",
    ),
    "API9:2023": _t(
        "Older versions and hosts of the API that are still answered.",
        "Versi dan host API lama yang masih dijawab.",
    ),
    "API10:2023": _t(
        "How the application treats what third-party services answer: read with the owner.",
        "Bagaimana aplikasi memperlakukan jawaban layanan pihak ketiga: dibaca bersama pemilik.",
    ),
}


def text(table: dict[str, dict[str, str]], key: str, lang: str = "en") -> str:
    entry = table.get(key) or {}
    return entry.get(lang) or entry.get("en") or ""
