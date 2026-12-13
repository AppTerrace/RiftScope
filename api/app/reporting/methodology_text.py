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
    "WSTG-INFO-02": _t(
        "A server that names itself in no header: a scan reads four headers of one page, and does not tell a server by how it answers.",
        "Server yang tidak menyebut dirinya di header mana pun: pemindaian membaca empat header dari satu halaman, dan tidak mengenali server dari cara ia menjawab.",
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
        "Views and requests that only appear after a click or a form a person fills in. A crawl that opens pages in a browser sees the requests their scripts send as they load; one that does not sees none of them.",
        "Tampilan dan permintaan yang baru muncul setelah diklik atau setelah formulir diisi orang. Perayapan yang membuka halaman di peramban melihat permintaan yang dikirim skrip saat halaman dimuat; perayapan tanpa peramban tidak melihatnya.",
    ),
    "WSTG-INFO-07": _t(
        "Walk the application's workflows as each role: a crawl follows links, not purposes.",
        "Telusuri alur kerja aplikasi sebagai setiap peran: perayapan mengikuti tautan, "
        "bukan tujuan.",
    ),
    "WSTG-INFO-08": _t(
        "Frameworks that announce nothing in a header or a script's name, and the "
        "components the server runs and how the application is built: those are not seen "
        "from outside, and are a person's to read from the build and its list of "
        "components.",
        "Kerangka kerja yang tidak menyebut dirinya di header atau nama skrip, serta "
        "komponen yang dijalankan server dan cara aplikasi dibangun: semua itu tidak "
        "terlihat dari luar, dan menjadi pekerjaan orang untuk dibaca dari proses build dan "
        "daftar komponennya.",
    ),
    "WSTG-INFO-09": _t(
        "Products the template library has no template for.",
        "Produk yang tidak memiliki template di pustaka template.",
    ),
    "WSTG-INFO-10": _t(
        "Ask the owner, and read what the answers imply: proxies, firewalls, where data is "
        "kept. A map is drawn from what is said and what every test shows, not from a "
        "request, so no scan draws it.",
        "Tanyakan kepada pemilik, dan baca apa yang tersirat dari jawaban: proxy, firewall, "
        "tempat data disimpan. Peta disusun dari apa yang dikatakan dan apa yang ditunjukkan "
        "setiap pengujian, bukan dari satu permintaan, jadi tidak ada pemindaian yang "
        "menyusunnya.",
    ),
    "WSTG-CONF-01": _t(
        "Ports outside the plan's list and UDP services outside the few a scan asks; a service "
        "that answers only inside TLS, which is named by its port; and sign-in beyond a short "
        "list of default credentials, tried only where state-changing tests are authorized and "
        "not at SSH, MySQL, SMB or remote desktop.",
        "Port di luar daftar rencana dan layanan UDP di luar beberapa yang ditanyai pemindaian; "
        "layanan yang hanya menjawab di dalam TLS, yang dinamai menurut port-nya; dan masuk di "
        "luar daftar pendek kredensial bawaan, yang hanya dicoba bila pengujian yang mengubah "
        "keadaan diizinkan, dan tidak pada SSH, MySQL, SMB, atau desktop jarak jauh.",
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
        "Administration pages under names of the application's own that no page, script or account of the scan leads to, and on other ports: a scan reads the paths the pages' scripts name and asks for a higher account's pages as a lower one.",
        "Halaman administrasi dengan nama khas aplikasi yang tidak dituju halaman, skrip, atau akun pemindaian mana pun, dan pada port lain: pemindaian membaca path yang disebut skrip halaman dan meminta halaman akun lebih tinggi sebagai akun lebih rendah.",
    ),
    "WSTG-CONF-06": _t(
        "Send the methods themselves, and the headers that override one: a scan sends one OPTIONS request and reads which methods the server says it accepts.",
        "Kirim metode-metode itu sendiri, dan header yang menimpa metode: pemindaian mengirim satu permintaan OPTIONS dan membaca metode apa yang menurut server diterimanya.",
    ),
    "WSTG-CONF-08": _t(
        "Whether the domains a crossdomain.xml or clientaccesspolicy.xml names should read the site's answers: a scan reads both files and reports a policy that lets any domain read; ZAP's attack, in a scan that carries the destructive authorization, asks for them too.",
        "Apakah domain yang disebut crossdomain.xml atau clientaccesspolicy.xml boleh membaca jawaban situs: pemindaian membaca kedua file dan melaporkan kebijakan yang mengizinkan domain mana pun membaca; serangan ZAP, dalam pemindaian dengan otorisasi destruktif, juga memintanya.",
    ),
    "WSTG-CONF-09": _t(
        "Needs access to the server: not something a request can show.",
        "Memerlukan akses ke server: bukan sesuatu yang dapat ditunjukkan oleh permintaan.",
    ),
    "WSTG-CONF-10": _t(
        "Whether a name that points at a service nobody holds can be claimed: a scan looks up the names under the target's own domain that its pages and scripts lead to (20 at most) and reports one that does not resolve; it asks no hosting provider.",
        "Apakah nama yang menunjuk ke layanan yang tidak dimiliki siapa pun dapat diklaim: pemindaian mencari nama di bawah domain target sendiri yang dituju halaman dan skripnya (paling banyak 20) dan melaporkan nama yang tidak dapat diresolusi; pemindaian tidak bertanya kepada penyedia hosting mana pun.",
    ),
    "WSTG-CONF-11": _t(
        "What each storage bucket lets anyone read or write: a scan lists the storage addresses the pages and scripts name, and asks nothing of them.",
        "Apa yang boleh dibaca atau ditulis siapa pun di setiap bucket penyimpanan: pemindaian mendaftar alamat penyimpanan yang disebut halaman dan skrip, dan tidak menanyakan apa pun kepadanya.",
    ),
    "WSTG-IDNT-01": _t(
        "Compare what each role is meant to do with what it can do, for the roles and functions no design rule names and for functions that write: a scan asks the permission rules of an approved design document as each account, with GET, and for a higher account's pages as a lower one.",
        "Bandingkan apa yang semestinya dilakukan setiap peran dengan apa yang dapat dilakukannya, untuk peran dan fungsi yang tidak disebut aturan desain mana pun dan untuk fungsi yang menulis: pemindaian menanyakan aturan izin dari dokumen desain yang disetujui sebagai tiap akun, dengan GET, dan meminta halaman akun lebih tinggi sebagai akun lebih rendah.",
    ),
    "WSTG-IDNT-02": _t(
        "Register as a person would: who may, with what identity, and what is checked. A "
        "scan registers only through an API function, as its specification says and with a "
        "property it does not offer (admin, role).",
        "Mendaftar seperti orang biasa: siapa yang boleh, dengan identitas apa, dan apa yang "
        "diperiksa. Pemindaian hanya mendaftar melalui fungsi API, sesuai spesifikasinya dan "
        "dengan properti yang tidak ditawarkannya (admin, role).",
    ),
    "WSTG-IDNT-03": _t(
        "Who can create, change and remove accounts, and whether that is checked: with the "
        "destructive authorization and approved functions that make, read and remove "
        "accounts, a scan sends the one that makes an account as a lower account asking for "
        "the highest account's role, the one that removes an account as a lower account "
        "and with no session, and one that changes an account as a lower account with the "
        "highest account's role — only for accounts it made itself. Changing the role of an "
        "account that was there before the scan, a page's form that makes accounts, and "
        "roles the scan has no account for are left.",
        "Siapa yang dapat membuat, mengubah, dan menghapus akun, dan apakah itu diperiksa: "
        "dengan otorisasi destruktif dan fungsi yang disetujui untuk membuat, membaca, dan "
        "menghapus akun, pemindaian mengirim fungsi pembuat akun sebagai akun lebih rendah "
        "sambil meminta peran akun tertinggi, fungsi penghapus akun sebagai akun lebih "
        "rendah dan tanpa sesi, serta fungsi pengubah akun sebagai akun lebih rendah dengan "
        "peran akun tertinggi — hanya untuk akun yang dibuatnya sendiri. Mengubah peran "
        "akun yang sudah ada sebelum pemindaian, formulir halaman yang membuat akun, dan "
        "peran yang akunnya "
        "tidak diberikan kepada pemindaian masih harus diuji.",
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
        "How user names are formed, and whether one can be guessed from another: that is "
        "read from the names the target uses. A scan compares what the sign-in and the reset "
        "form answer for a name that exists and one that does not, and tries no list of "
        "names: each would be a wrong sign-in, and a name that exists is someone's account, "
        "which wrong sign-ins can lock.",
        "Bagaimana nama pengguna dibentuk, dan apakah satu dapat ditebak dari yang lain: hal "
        "itu dibaca dari nama-nama yang dipakai target. Pemindaian membandingkan jawaban "
        "proses masuk dan formulir pengaturan ulang untuk nama yang ada dan nama yang tidak "
        "ada, dan tidak mencoba daftar nama: setiap nama akan menjadi upaya masuk yang salah, "
        "dan nama yang ada adalah akun seseorang, yang dapat terkunci oleh upaya masuk yang "
        "salah.",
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
        "What someone who takes a remember-me cookie can do with it: where the login form offers the box, a scan signs in once more with it ticked and reads whether the cookie holds the password or the account's name, and whether it lacks a flag the session cookie has.",
        "Apa yang dapat dilakukan orang yang mengambil cookie 'ingat saya': bila formulir masuk menawarkan kotaknya, pemindaian masuk sekali lagi dengan kotak dicentang dan membaca apakah cookie memuat kata sandi atau nama akun, dan apakah cookie tidak memiliki tanda yang dimiliki cookie sesi.",
    ),
    "WSTG-ATHN-07": _t(
        "Common and breached passwords, the account's own name, reuse, ageing and the "
        "longest password taken, at registration and at every change of password: a scan "
        "sends one registration with a password of seven characters, through an API "
        "function that registers, and tries nothing else.",
        "Kata sandi umum dan yang pernah bocor, nama akun itu sendiri, penggunaan ulang, "
        "masa berlaku, dan kata sandi terpanjang yang diterima, saat pendaftaran dan setiap "
        "penggantian kata sandi: pemindaian mengirim satu pendaftaran dengan kata sandi "
        "tujuh karakter, melalui fungsi API yang mendaftarkan akun, dan tidak mencoba yang "
        "lain.",
    ),
    "WSTG-ATHN-08": _t(
        "Whether the questions can be guessed or looked up: that turns on the people who "
        "answer them, and finding out means trying answers for an account, which guesses at "
        "someone's secret and can lock the account. No scan does it.",
        "Apakah pertanyaan dapat ditebak atau dicari jawabannya: hal itu bergantung pada "
        "orang yang menjawabnya, dan untuk mengetahuinya harus mencoba jawaban untuk sebuah "
        "akun, yang berarti menebak rahasia seseorang dan dapat mengunci akun itu. Tidak ada "
        "pemindaian yang melakukannya.",
    ),
    "WSTG-ATHN-09": _t(
        "Walk the change and reset flows: tokens, links, what the old password is asked for. A scan reads no mail: of a reset it sees only whether the form tells an account that exists from one that does not, which is the case of account enumeration. With the destructive authorization and two accounts that sign in through a form, it sends an approved function that sets a password for one account as the other, and asks whether a session opened before the change is still signed in.",
        "Telusuri alur penggantian dan pengaturan ulang: token, tautan, kapan kata sandi lama diminta. Pemindaian tidak membaca surel: dari pengaturan ulang ia hanya melihat apakah formulir membedakan akun yang ada dari yang tidak ada, yaitu kasus enumerasi akun. Dengan otorisasi destruktif dan dua akun yang masuk melalui formulir, pemindaian mengirim fungsi yang disetujui yang menetapkan kata sandi satu akun sebagai akun lainnya, dan menanyakan apakah sesi yang dibuka sebelum penggantian masih masuk.",
    ),
    "WSTG-ATHN-10": _t(
        "Mobile sites, apps, call centres and older interfaces that sign the same users in: "
        "they are other hosts, other applications or no application at all, and a scan asks "
        "only the target it was given. Where the scope does not allow testing them, the "
        "guide asks that their existence be written down.",
        "Situs seluler, aplikasi, pusat panggilan, dan antarmuka lama yang memasukkan "
        "pengguna yang sama: semuanya adalah host lain, aplikasi lain, atau sama sekali "
        "bukan aplikasi, dan pemindaian hanya menanyai target yang diberikan kepadanya. Jika "
        "cakupan tidak mengizinkan pengujiannya, panduan meminta agar keberadaannya dicatat.",
    ),
    "WSTG-ATHZ-01": _t(
        "Parameters that name a file in the body of a request that writes, and encodings a filter lets through: a scan writes its two proof paths into query parameters, the path, cookies and a few headers, by GET.",
        "Parameter yang menyebut berkas di badan permintaan yang menulis, dan pengodean yang lolos dari filter: pemindaian menulis dua path buktinya ke parameter kueri, path, cookie, dan beberapa header, dengan GET.",
    ),
    "WSTG-ATHZ-02": _t(
        "Roles the scan was given no account for, and what a role may do in the pages rather than see: a scan asks, with GET, for the pages a higher account is linked to as each lower one, and sends no page's form as another role. With the destructive authorization and approved functions it sends a function that writes to a higher account's object as a lower one, and a higher account's function that makes, changes or removes accounts as a lower one, for accounts it made itself.",
        "Peran yang akunnya tidak diberikan kepada pemindaian, dan apa yang boleh dilakukan suatu peran di halaman, bukan hanya dilihatnya: pemindaian meminta, dengan GET, halaman yang ditautkan bagi akun lebih tinggi sebagai tiap akun di bawahnya, dan tidak mengirim formulir halaman sebagai peran lain. Dengan otorisasi destruktif dan fungsi yang disetujui, pemindaian mengirim fungsi yang menulis ke objek akun lebih tinggi sebagai akun lebih rendah, serta fungsi akun lebih tinggi yang membuat, mengubah, atau menghapus akun sebagai akun lebih rendah, untuk akun yang dibuatnya sendiri.",
    ),
    "WSTG-ATHZ-03": _t(
        "Whether a user can give themselves a higher role through a page's form — a profile, a setting: a scan sends a role or another property only to approved API functions, at registration, where an object shows a property its write does not offer, and where a lower account makes an account with the highest account's role or gives that role to an account the scan made.",
        "Apakah pengguna dapat memberi dirinya peran lebih tinggi melalui formulir halaman — profil, pengaturan: pemindaian mengirim peran atau properti lain hanya ke fungsi API yang disetujui, saat pendaftaran, bila objek menampilkan properti yang tidak ditawarkan fungsi tulisnya, dan bila akun lebih rendah membuat akun dengan peran akun tertinggi atau memberikan peran itu kepada akun yang dibuat pemindaian.",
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
        "How unpredictable the identifier is beyond what two samples show, and what a holder can change in a token: a scan reads a token's algorithm, its expiry and whether a well-known secret signs it, compares the identifiers of two sign-ins (counting, alike, holding the account's name or the time), and, with the destructive authorization and a bearer token, sends the scan's own token with its key confused, its kid or embedded key replaced and its account claim changed.",
        "Seberapa sulit pengenal ditebak di luar apa yang ditunjukkan dua sampel, dan apa yang dapat diubah pemegang token: pemindaian membaca algoritma token, masa berlakunya, dan apakah token ditandatangani dengan rahasia yang umum dikenal, membandingkan pengenal dari dua kali masuk (berurutan, mirip, memuat nama akun atau waktu), dan, dengan otorisasi destruktif dan token bearer, mengirim token pemindaian sendiri dengan kunci yang dikacaukan, kid atau kunci tertanam yang diganti, dan klaim akun yang diubah.",
    ),
    "WSTG-SESS-02": _t(
        "A cookie's Domain, Path and lifetime, and cookies set anywhere but on the first pages and at sign-in: a scan reads Secure, HttpOnly, SameSite and the __Host- prefix of those.",
        "Domain, Path, dan masa berlaku cookie, serta cookie yang ditetapkan di luar halaman pertama dan proses masuk: pemindaian membaca Secure, HttpOnly, SameSite, dan awalan __Host- dari cookie tersebut.",
    ),
    "WSTG-SESS-03": _t(
        "Whether an identifier an attacker chose is taken — one put into the address or set from another host: a scan sees whether signing in through a form issues a new one, and does not ask a login that hands out a token.",
        "Apakah pengenal yang dipilih penyerang diterima — yang diletakkan di alamat atau ditetapkan dari host lain: pemindaian melihat apakah proses masuk melalui formulir menerbitkan pengenal baru, dan tidak menanyakannya pada proses masuk yang memberikan token.",
    ),
    "WSTG-SESS-04": _t(
        "Identifiers in addresses, in logs and in what a proxy keeps.",
        "Pengenal di alamat, di log, dan pada apa yang disimpan proxy.",
    ),
    "WSTG-SESS-05": _t(
        "Forms a plan of input tests did not include, and requests a page's script sends: a scan sends the planned forms without their token and as another site would, and reads a sign-in through an identity provider, where its browser traced one, for an authorization request with neither state nor a code challenge.",
        "Formulir yang tidak termasuk dalam rencana uji masukan, dan permintaan yang dikirim skrip halaman: pemindaian mengirim formulir yang direncanakan tanpa tokennya dan seperti situs lain mengirimnya, dan membaca proses masuk melalui penyedia identitas, bila perambannya menelusurinya, untuk permintaan otorisasi tanpa state maupun code challenge.",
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
        "How long an idle session lasts beyond what one run waits: a scan reads whether a token carries an expiry and how long it says it is good for; where the target's settings state an idle time (60 minutes at most), it asks a session left unused since the run began when the run ends; with the destructive authorization, it sends a token whose expiry is past.",
        "Berapa lama sesi yang diam bertahan di luar waktu tunggu satu pemindaian: pemindaian membaca apakah token memiliki masa berlaku dan berapa lama token menyatakan dirinya berlaku; bila pengaturan target menyebut waktu diam (paling lama 60 menit), pemindaian menanyakan sesi yang tidak dipakai sejak pemindaian dimulai saat pemindaian berakhir; dengan otorisasi destruktif, pemindaian mengirim token yang masa berlakunya sudah lewat.",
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
        "Inputs in the body of a request no planned form sends, and contexts that need a click: a scan asks query parameters, the path, cookies and a few headers by GET, and the fields of the forms in an approved plan of input tests.",
        "Masukan di badan permintaan yang tidak dikirim formulir terencana mana pun, dan konteks yang memerlukan klik: pemindaian menanyakan parameter kueri, path, cookie, dan beberapa header dengan GET, serta field formulir dalam rencana uji masukan yang disetujui.",
    ),
    "WSTG-INPV-02": _t(
        "Where a stored value is shown that the scan does not read: to other users, in an "
        "administrator's view, in e-mail. A scan reads the pages its crawl found.",
        "Di mana nilai tersimpan ditampilkan yang tidak dibaca pemindaian: kepada pengguna "
        "lain, di tampilan administrator, di surel. Pemindaian membaca halaman yang ditemukan "
        "perayapannya.",
    ),
    "WSTG-INPV-03": _t(
        "Ask protected pages with every other method and see whether the check still holds: a scan with two accounts asks a page refused to one of them again by HEAD; ZAP's attack sends a form's POST as GET and asks a refused page again in other spellings.",
        "Minta halaman terlindungi dengan setiap metode lain dan lihat apakah pemeriksaan tetap berlaku: pemindaian dengan dua akun meminta lagi dengan HEAD halaman yang ditolak bagi salah satunya; serangan ZAP mengirim POST formulir sebagai GET dan meminta lagi halaman yang ditolak dengan ejaan lain.",
    ),
    "WSTG-INPV-04": _t(
        "Which value each layer reads when a parameter comes twice: a scan sends it twice "
        "and reports only a failure.",
        "Nilai mana yang dibaca setiap lapisan saat parameter dikirim dua kali: pemindaian "
        "mengirimnya dua kali dan hanya melaporkan kegagalan.",
    ),
    "WSTG-INPV-05": _t(
        "Second-order injection, and a database that gives no error, no difference and no pause to read. With the destructive authorization a scan writes into forms, links, the path, cookies, a few headers and the fields of a body a page's script sends; without it, it reads the errors its markers provoke.",
        "Injeksi orde kedua, dan basis data yang tidak memberi kesalahan, perbedaan, atau jeda untuk dibaca. Dengan otorisasi destruktif pemindaian menulis ke formulir, tautan, path, cookie, beberapa header, dan field badan yang dikirim skrip halaman; tanpa itu, pemindaian membaca kesalahan yang dipicu penandanya.",
    ),
    "WSTG-INPV-06": _t(
        "Where the application searches a directory: filter characters in those inputs. Only ZAP's attack sends them.",
        "Di tempat aplikasi mencari di direktori: karakter filter pada masukan tersebut. Hanya serangan ZAP yang mengirimnya.",
    ),
    "WSTG-INPV-07": _t(
        "Where the application takes XML: entities, external references, injected elements. Only ZAP's attack sends them, to the requests it is handed.",
        "Di tempat aplikasi menerima XML: entitas, referensi eksternal, elemen yang disisipkan. Hanya serangan ZAP yang mengirimnya, ke permintaan yang diserahkan kepadanya.",
    ),
    "WSTG-INPV-08": _t(
        "Whether the server runs include directives written into a page. Only ZAP's attack asks.",
        "Apakah server menjalankan direktif include yang ditulis ke halaman. Hanya serangan ZAP yang menanyakannya.",
    ),
    "WSTG-INPV-09": _t(
        "Where the application queries XML data: quotes and conditions in those inputs. Only ZAP's attack sends them.",
        "Di tempat aplikasi menanyakan data XML: tanda kutip dan kondisi pada masukan tersebut. Hanya serangan ZAP yang mengirimnya.",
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
        "Blind injection with no pause to measure and no echo to read, and inputs no page and no approved function shows: a scan writes into forms, links, the path, cookies, a few headers and the fields of a body a page's script sends.",
        "Injeksi buta tanpa jeda yang dapat diukur dan tanpa gema yang dapat dibaca, serta masukan yang tidak ditampilkan halaman atau fungsi yang disetujui mana pun: pemindaian menulis ke formulir, tautan, path, cookie, beberapa header, dan field badan yang dikirim skrip halaman.",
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
    "WSTG-INPV-17": _t(
        "The Host header itself, and what is built from it elsewhere — a reset link sent by mail, a cached page: a scan sends the forwarding headers on one request and reads whether its host comes back.",
        "Header Host itu sendiri, dan apa yang dibangun darinya di tempat lain — tautan pengaturan ulang yang dikirim lewat surel, halaman yang tersimpan di cache: pemindaian mengirim header penerusan pada satu permintaan dan membaca apakah host miliknya muncul kembali.",
    ),
    "WSTG-INPV-18": _t(
        "Inputs in the body of a request that writes, and templates that show nothing of what they evaluate: a scan writes an arithmetic expression into query parameters, the path, cookies and a few headers, by GET.",
        "Masukan di badan permintaan yang menulis, dan template yang tidak menampilkan hasil evaluasinya: pemindaian menulis ekspresi aritmetika ke parameter kueri, path, cookie, dan beberapa header, dengan GET.",
    ),
    "WSTG-INPV-19": _t(
        "Requests the server makes that never reach an address of ours: internal hosts, "
        "other schemes.",
        "Permintaan yang dibuat server tetapi tidak pernah mencapai alamat kami: host "
        "internal, skema lain.",
    ),
    "WSTG-ERRH-01": _t(
        "Errors that only a particular input, state or load brings out: a scan asks once for a path that is not there, and reads what its other tests provoke.",
        "Kesalahan yang hanya muncul karena masukan, keadaan, atau beban tertentu: pemindaian meminta sekali path yang tidak ada, dan membaca apa yang dipicu pengujiannya yang lain.",
    ),
    "WSTG-ERRH-02": _t(
        "Stack traces behind a sign-in or deep in a workflow: a scan asks once for a path that is not there.",
        "Stack trace di balik proses masuk atau jauh di dalam alur kerja: pemindaian meminta sekali path yang tidak ada.",
    ),
    "WSTG-CRYP-01": _t(
        "The cipher suites the server accepts: a scan reads the certificate and the old "
        "protocol versions.",
        "Cipher suite yang diterima server: pemindaian membaca sertifikat dan versi protokol lama.",
    ),
    "WSTG-CRYP-02": _t(
        "Encrypted values a visitor holds, changed a byte at a time. Only ZAP's attack tries it, and tells an oracle by its error message.",
        "Nilai terenkripsi yang dipegang pengunjung, diubah satu byte setiap kali. Hanya serangan ZAP yang mencobanya, dan mengenali oracle dari pesan kesalahannya.",
    ),
    "WSTG-CRYP-03": _t(
        "Sensitive values in addresses and in what the application sends to others.",
        "Nilai sensitif di alamat dan pada apa yang dikirim aplikasi ke pihak lain.",
    ),
    "WSTG-CRYP-04": _t(
        "How the application encrypts and hashes what it keeps: read with the owner. A scan reads only its own session token: whether it is signed, and whether a secret from a public list signs it.",
        "Bagaimana aplikasi mengenkripsi dan melakukan hash atas apa yang disimpannya: dibaca bersama pemilik. Pemindaian hanya membaca token sesinya sendiri: apakah ditandatangani, dan apakah rahasia dari daftar publik yang menandatanganinya.",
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
        "Whether values the application relies on can be changed where they are kept, beyond what a scan changes: the hidden, read-only and disabled fields of the forms in its plan, a number an earlier step of a recorded flow settled, and a property an API's write does not offer.",
        "Apakah nilai yang diandalkan aplikasi dapat diubah di tempat penyimpanannya, di luar yang diubah pemindaian: field tersembunyi, hanya-baca, dan nonaktif pada formulir dalam rencananya, angka yang ditetapkan langkah sebelumnya dalam alur yang direkam, dan properti yang tidak ditawarkan fungsi tulis API.",
    ),
    "WSTG-BUSL-04": _t(
        "What the time an answer takes gives away, and what can be done between two steps, anywhere but where a scan asks: the sign-in, timed for a name that exists and one that does not, and a marked step of a recorded flow sent twice at the same instant.",
        "Apa yang dibocorkan oleh lamanya jawaban, dan apa yang dapat dilakukan di antara dua langkah, di luar tempat yang ditanyakan pemindaian: proses masuk, yang diukur waktunya untuk nama yang ada dan yang tidak ada, serta langkah bertanda dalam alur yang direkam yang dikirim dua kali pada saat yang sama.",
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
    "WSTG-BUSL-08": _t(
        "An upload that is taken and not served again, and one a page's script sends: a scan sends five files to two upload forms and reports a file it finds served.",
        "Unggahan yang diterima tetapi tidak disajikan kembali, dan unggahan yang dikirim skrip halaman: pemindaian mengirim lima berkas ke dua formulir unggah dan melaporkan berkas yang ditemukannya disajikan.",
    ),
    "WSTG-BUSL-09": _t(
        "Files made to harm whoever opens them, and whether uploads are scanned.",
        "Berkas yang dibuat untuk merugikan pembukanya, dan apakah unggahan dipindai.",
    ),
    "WSTG-CLNT-01": _t(
        "Read how the page's scripts use the fragment, stored values and messages. With a crawl that opens pages in a browser, a scan asks whether a page's script writes a parameter of its address into the page as markup; without one, nothing asks.",
        "Baca bagaimana skrip halaman memakai fragmen, nilai tersimpan, dan pesan. Dengan perayapan yang membuka halaman di peramban, pemindaian menanyakan apakah skrip halaman menulis parameter alamatnya ke halaman sebagai markup; tanpa itu, tidak ada yang menanyakannya.",
    ),
    "WSTG-CLNT-02": _t(
        "Inputs a script evaluates that are no parameter of the address, and sinks that fire only on a click: with a browser, a scan sees whether a script placed in a parameter runs when the page loads.",
        "Masukan yang dievaluasi skrip yang bukan parameter alamat, dan sink yang baru aktif saat diklik: dengan peramban, pemindaian melihat apakah skrip yang diletakkan di parameter berjalan saat halaman dimuat.",
    ),
    "WSTG-CLNT-03": _t(
        "Markup a page's script writes from anything but a parameter of its address, and all of it where the crawl opened no browser.",
        "Markup yang ditulis skrip halaman dari apa pun selain parameter alamatnya, dan seluruhnya bila perayapan tidak membuka peramban.",
    ),
    "WSTG-CLNT-04": _t(
        "A page's own script that reads the address and sends the visitor on: a scan reads where the server's answer sends them, and loads no script for it.",
        "Skrip halaman itu sendiri yang membaca alamat lalu mengarahkan pengunjung: pemindaian membaca ke mana jawaban server mengarahkan, dan tidak memuat skrip untuk itu.",
    ),
    "WSTG-CLNT-05": _t(
        "Inputs that reach a style sheet or a style attribute, and what the rules they add "
        "can do there: a scan reports a value there only where it can leave the style (a raw "
        "< and >, or the attribute's quote), and does not judge the style rules it could "
        "add, which a browser shows.",
        "Masukan yang sampai ke lembar gaya atau atribut style, dan apa yang dapat dilakukan "
        "aturan yang ditambahkannya di sana: pemindaian melaporkan nilai di sana hanya jika "
        "nilai itu dapat keluar dari gaya (< dan > mentah, atau tanda kutip atribut), dan "
        "tidak menilai aturan gaya yang dapat ditambahkannya, yang terlihat di peramban.",
    ),
    "WSTG-CLNT-06": _t(
        "Inputs that choose what a page loads through its script — a request, a style sheet, an object: a scan reports a value the server writes at the start of the address a script, a frame or a link loads.",
        "Masukan yang menentukan apa yang dimuat halaman melalui skripnya — permintaan, lembar gaya, objek: pemindaian melaporkan nilai yang ditulis server di awal alamat yang dimuat skrip, frame, atau tautan.",
    ),
    "WSTG-CLNT-08": _t(
        "Applies only where the site still serves Flash files, which current browsers no "
        "longer run; testing one means decompiling it, which a scan does not do.",
        "Hanya berlaku jika situs masih menyajikan berkas Flash, yang tidak lagi dijalankan "
        "peramban saat ini; mengujinya berarti mendekompilasi berkas itu, yang tidak "
        "dilakukan pemindaian.",
    ),
    "WSTG-CLNT-09": _t(
        "Frame the page in a browser and see whether it can be used there: a scan reads the "
        "headers.",
        "Bingkai halaman di peramban dan lihat apakah dapat digunakan di sana: pemindaian "
        "membaca header.",
    ),
    "WSTG-CLNT-10": _t(
        "The application's WebSocket messages: authentication, authorization and input "
        "handling inside the socket. A scan reads the addresses the scripts name and sends "
        "each one opening handshake as the site and one with another site's origin; it "
        "sends and reads no message.",
        "Pesan WebSocket aplikasi: autentikasi, otorisasi, dan penanganan masukan di dalam "
        "soket. Pemindaian membaca alamat yang disebut skrip dan mengirim ke masing-masing "
        "satu handshake pembuka sebagai situs itu dan satu dengan origin situs lain; "
        "pemindaian tidak mengirim atau membaca pesan apa pun.",
    ),
    "WSTG-CLNT-11": _t(
        "What a message handler does with what it is sent, and handlers a reading of the "
        "text cannot follow (packed files, a handler handed on to another function): a scan "
        "reads the scripts for a message posted to any origin and a listener that does not "
        "check the sender, and runs nothing.",
        "Apa yang dilakukan penangan pesan dengan isi yang dikirim kepadanya, dan penangan "
        "yang tidak dapat diikuti dengan membaca teks (berkas yang dipadatkan, penangan yang "
        "diteruskan ke fungsi lain): pemindaian membaca skrip untuk pesan yang dikirim ke "
        "origin mana pun dan listener yang tidak memeriksa pengirim, dan tidak menjalankan "
        "apa pun.",
    ),
    "WSTG-CLNT-12": _t(
        "What else the application keeps in local and session storage: a scan reads, after its browser signed in, whether the session's token is kept there.",
        "Apa lagi yang disimpan aplikasi di local storage dan session storage: pemindaian membaca, setelah perambannya masuk, apakah token sesi disimpan di sana.",
    ),
    "WSTG-CLNT-13": _t(
        "Scripts that carry a signed-in user's data and can be loaded from another site: "
        "finding them means asking every script with a session and without one and reading "
        "what differs, and whether another site gets one with a visitor's session turns on "
        "the session cookie's SameSite setting and the browser. No scan does it yet.",
        "Skrip yang membawa data pengguna yang masuk dan dapat dimuat dari situs lain: "
        "menemukannya berarti meminta setiap skrip dengan sesi dan tanpa sesi lalu membaca "
        "perbedaannya, dan apakah situs lain mendapatkannya dengan sesi pengunjung "
        "bergantung pada pengaturan SameSite cookie sesi dan perambannya. Belum ada "
        "pemindaian yang melakukannya.",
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
        "Upload sizes and how many calls a caller may make, which take load to measure: a scan asks a list's page-size parameter for far more items (three GETs), and sends a GraphQL endpoint one deep query, one with many aliases and many queries in one request.",
        "Ukuran unggahan dan berapa banyak panggilan yang boleh dibuat, yang perlu beban untuk diukur: pemindaian meminta parameter ukuran halaman sebuah daftar untuk jauh lebih banyak item (tiga GET), dan mengirim ke endpoint GraphQL satu kueri dalam, satu dengan banyak alias, dan banyak kueri dalam satu permintaan.",
    ),
    "API5:2023": _t(
        "Functions that act rather than serve an object, called as a lower role: a scan "
        "compares a signed-in caller with none, asks for a higher account's objects as a "
        "lower one, and — with the destructive authorization — sends a function that makes, "
        "changes or removes accounts, or one a rule of the design says is not for every "
        "account, as a lower account. Other functions that act are left.",
        "Fungsi yang bertindak, bukan menyajikan objek, dipanggil sebagai peran lebih "
        "rendah: pemindaian membandingkan pemanggil yang masuk dengan yang tidak, meminta "
        "objek akun lebih tinggi sebagai akun lebih rendah, dan — dengan otorisasi "
        "destruktif — mengirim fungsi yang membuat, mengubah, atau menghapus akun, atau "
        "fungsi yang menurut aturan desain bukan untuk setiap akun, sebagai akun lebih "
        "rendah. Fungsi lain yang bertindak masih harus diuji.",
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
        "Older hosts of the API, versions named other than in the address (a header, a "
        "parameter), and whether every version is documented and owned: a scan asks the "
        "versioned addresses it knows one version down and at version 1, and the usual "
        "places of API documentation.",
        "Host API lama, versi yang disebut selain di alamat (header, parameter), dan apakah "
        "setiap versi terdokumentasi dan ada pemiliknya: pemindaian menanyakan alamat "
        "berversi yang diketahuinya satu versi di bawahnya dan pada versi 1, serta tempat "
        "dokumentasi API yang biasa.",
    ),
    "API10:2023": _t(
        "How the application treats what third-party services answer: read with the owner.",
        "Bagaimana aplikasi memperlakukan jawaban layanan pihak ketiga: dibaca bersama pemilik.",
    ),
}


def text(table: dict[str, dict[str, str]], key: str, lang: str = "en") -> str:
    entry = table.get(key) or {}
    return entry.get(lang) or entry.get("en") or ""
