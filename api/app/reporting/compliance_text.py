"""The compliance catalog in Bahasa Indonesia.

The catalog itself (app/compliance.py) carries each control's identifier and
a title in English. A report written in Bahasa Indonesia names the same
controls in Bahasa: the titles here, by framework and identifier. They are
our own short descriptions of what a control asks for — not the standard's
text, and not a translation of the regulation's wording — beside the
identifier an auditor looks up.

A control without a title here is shown with its English one: a test holds
that there is none.
"""

from __future__ import annotations

from app import compliance
from app.compliance import ASVS, ASVS5, BI, BSSN, ISO, MASVS, OJK, PCI, PDP

# A framework as a report in Bahasa Indonesia names it.
LABELS_ID: dict[str, str] = {
    PCI: "PCI DSS v4.0.1",
    ISO: "ISO/IEC 27001:2022 Lampiran A",
    ASVS: "OWASP ASVS 4.0.3",
    ASVS5: "OWASP ASVS 5.0.0",
    MASVS: "OWASP MASVS 2.1",
    OJK: "OJK — bank umum (POJK 11/POJK.03/2022, SEOJK 29/SEOJK.03/2022, POJK 21/2023)",
    BI: "Bank Indonesia — sistem pembayaran (PBI 2/2024, PADG 24/2024, PBI 23/6/PBI/2021, "
    "PBI 23/7/PBI/2021, SNAP v1.0.2)",
    PDP: "UU 27/2022 — Pelindungan Data Pribadi",
    BSSN: "BSSN — Sistem Pemerintahan Berbasis Elektronik (Peraturan BSSN 4/2021, aplikasi "
    "berbasis web)",
}

TITLES_ID: dict[str, dict[str, str]] = {
    PCI: {
        "2.2.2": "Akun bawaan vendor diganti kata sandinya, atau dihapus atau dinonaktifkan",
        "2.2.4": "Hanya layanan, protokol, dan fungsi yang diperlukan yang diaktifkan",
        "2.2.6": "Parameter keamanan sistem dikonfigurasi untuk mencegah penyalahgunaan",
        "4.2.1": "Kriptografi yang kuat dan sertifikat yang sah melindungi PAN yang dikirim "
        "melalui jaringan publik terbuka",
        "6.2.4": "Perangkat lunak yang dibuat sendiri dirancang untuk mencegah serangan umum "
        "(injeksi, serangan terhadap struktur data, penyalahgunaan kriptografi, "
        "penyalahgunaan logika bisnis, serta pelewatan kontrol akses dan autentikasi)",
        "6.3.1": "Kerentanan keamanan diidentifikasi dan diperingkat menurut risikonya",
        "6.3.2": "Inventaris komponen perangkat lunak buatan sendiri dan pihak ketiga dipelihara",
        "6.3.3": "Kerentanan yang diketahui dihilangkan dengan memasang patch dan pembaruan "
        "keamanan",
        "6.4.3": "Skrip yang dimuat halaman pembayaran diotorisasi dan diperiksa integritasnya",
        "7.3.1": "Sistem kontrol akses membatasi akses menurut kebutuhan untuk mengetahui",
        "8.2.8": "Sesi yang tidak aktif meminta autentikasi ulang setelah 15 menit",
        "8.3.1": "Setiap akses pengguna diautentikasi dengan sedikitnya satu faktor",
        "8.3.2": "Faktor autentikasi tidak terbaca saat dikirim maupun disimpan",
        "8.3.4": "Percobaan autentikasi yang gagal berulang kali mengunci akun",
        "8.3.6": "Kata sandi memenuhi panjang dan kompleksitas minimum",
        "8.6.2": "Kata sandi akun aplikasi dan sistem yang dapat masuk secara interaktif "
        "tidak ditulis langsung dalam skrip, konfigurasi, atau kode sumber",
        "10.2.1": "Log audit diaktifkan dan berjalan untuk semua komponen sistem",
    },
    ISO: {
        "A.5.15": "Kontrol akses",
        "A.5.17": "Informasi autentikasi",
        "A.5.34": "Privasi dan pelindungan data pribadi",
        "A.8.3": "Pembatasan akses informasi",
        "A.8.4": "Akses ke kode sumber",
        "A.8.5": "Autentikasi yang aman",
        "A.8.8": "Pengelolaan kerentanan teknis",
        "A.8.9": "Manajemen konfigurasi",
        "A.8.12": "Pencegahan kebocoran data",
        "A.8.15": "Pencatatan log",
        "A.8.20": "Keamanan jaringan",
        "A.8.24": "Penggunaan kriptografi",
        "A.8.26": "Persyaratan keamanan aplikasi",
        "A.8.28": "Pengodean yang aman",
    },
    ASVS: {
        "V2": "Autentikasi",
        "V2.1": "Keamanan kata sandi",
        "V2.2": "Keamanan autentikator secara umum",
        "V2.4": "Penyimpanan kredensial",
        "V2.10": "Autentikasi layanan",
        "V3.2": "Pengikatan sesi",
        "V3.3": "Pengakhiran sesi",
        "V3.4": "Manajemen sesi berbasis cookie",
        "V3.5": "Manajemen sesi berbasis token",
        "V4.1": "Rancangan kontrol akses secara umum",
        "V4.2": "Kontrol akses pada tingkat operasi",
        "V4.3": "Pertimbangan kontrol akses lainnya",
        "V5.1": "Validasi masukan",
        "V5.2": "Sanitasi dan sandboxing",
        "V5.3": "Pengodean keluaran dan pencegahan injeksi",
        "V5.4": "Memori, string, dan kode tak terkelola",
        "V5.5": "Pencegahan deserialisasi",
        "V6.2": "Algoritma",
        "V6.3": "Nilai acak",
        "V6.4": "Pengelolaan rahasia",
        "V7.1": "Isi log",
        "V7.2": "Pemrosesan log",
        "V7.4": "Penanganan galat",
        "V8.1": "Pelindungan data secara umum",
        "V8.2": "Pelindungan data di sisi klien",
        "V8.3": "Data pribadi yang sensitif",
        "V9.1": "Keamanan komunikasi klien",
        "V9.2": "Keamanan komunikasi server",
        "V10.3": "Integritas aplikasi",
        "V11.1": "Keamanan logika bisnis",
        "V12.2": "Integritas berkas",
        "V12.3": "Eksekusi berkas",
        "V12.5": "Pengunduhan berkas",
        "V12.6": "Pelindungan terhadap SSRF",
        "V14.1": "Build dan penerapan",
        "V14.2": "Dependensi",
        "V14.3": "Pengungkapan keamanan yang tidak disengaja",
        "V14.4": "Header keamanan HTTP",
        "V14.5": "Validasi header permintaan HTTP",
    },
    MASVS: {
        "MASVS-STORAGE-1": "Aplikasi menyimpan data sensitif dengan aman",
        "MASVS-STORAGE-2": "Aplikasi mencegah kebocoran data sensitif",
        "MASVS-CRYPTO-1": "Aplikasi memakai kriptografi yang kuat dan mutakhir sesuai praktik "
        "terbaik",
        "MASVS-CRYPTO-2": "Aplikasi mengelola kunci sesuai praktik terbaik",
        "MASVS-AUTH-1": "Aplikasi memakai protokol autentikasi dan otorisasi yang aman",
        "MASVS-NETWORK-1": "Aplikasi mengamankan seluruh lalu lintas jaringan",
        "MASVS-PLATFORM-1": "Aplikasi memakai mekanisme IPC dengan aman",
        "MASVS-PLATFORM-2": "Aplikasi memakai WebView dengan aman",
        "MASVS-CODE-3": "Aplikasi hanya memakai komponen perangkat lunak tanpa kerentanan "
        "yang diketahui",
        "MASVS-CODE-4": "Aplikasi memvalidasi dan membersihkan semua masukan yang tidak tepercaya",
        "MASVS-RESILIENCE-4": "Aplikasi menerapkan teknik anti-analisis dinamis",
        "MASVS-PRIVACY-1": "Aplikasi meminimalkan akses ke data dan sumber daya sensitif",
    },
    OJK: {
        "POJK 11/2022 Ps. 16": "Pengamanan informasi dilaksanakan secara efektif: "
        "kerahasiaan, integritas, dan ketersediaan informasi yang dikelola bank, sesuai "
        "risikonya",
        "POJK 11/2022 Ps. 17": "Jaringan komunikasi yang disediakan bank menjaga "
        "kerahasiaan, integritas, dan ketersediaan",
        "POJK 11/2022 Ps. 21": "Ketahanan siber: aset, ancaman, dan kerentanan "
        "diidentifikasi, aset dilindungi, insiden dideteksi, ditanggulangi, dan dipulihkan",
        "POJK 11/2022 Ps. 24": "Keamanan siber diuji berdasarkan analisis kerentanan secara "
        "berkala — penjelasannya memberi penetration test sebagai contoh — dan hasilnya "
        "disampaikan kepada OJK bersama laporan kondisi terkini penyelenggaraan TI bank",
        "POJK 11/2022 Ps. 44": "Prinsip pelindungan data pribadi diterapkan di setiap "
        "pemrosesan data pribadi oleh bank",
        "POJK 11/2022 Ps. 54(2)": "Jejak audit atas seluruh kegiatan penyelenggaraan TI "
        "tersedia untuk pengawasan, penegakan hukum, sengketa, verifikasi, dan pengujian",
        "SEOJK 29/2022 IV.3.e": "Keamanan data dan informasi dikelola untuk melindungi "
        "kerahasiaan, integritas, dan ketersediaannya",
        "SEOJK 29/2022 IV.3.f": "Jaringan, perangkat keras, dan perangkat lunak dilindungi",
        "SEOJK 29/2022 IV.3.g": "Akses dan pengguna dikelola agar tidak ada tindakan tanpa "
        "otorisasi pada perangkat, infrastruktur jaringan, dan komponen sistem",
        "SEOJK 29/2022 IV.3.i": "Secure coding diterapkan dalam pengembangan sistem dan "
        "aplikasi untuk meminimalkan kerentanannya",
        "SEOJK 29/2022 IV.3.j": "Patching berjalan baik, dan seluruh komponen perangkat "
        "lunak, jaringan, basis data, dan sistem operasi dijaga andal dan mutakhir",
        "SEOJK 29/2022 VII": "Pengujian keamanan berdasarkan analisis kerentanan diawali "
        "identifikasi kerentanan dan dilanjutkan penetration test, secara berkala, pada "
        "perangkat lunak dan perangkat keras yang digunakan bank",
        "POJK 21/2023 Ps. 9(1)": "Transaksi keuangan diverifikasi dengan sedikitnya dua "
        "faktor autentikasi",
    },
    BI: {
        "PBI 2/2024 Ps. 30": "Pemantauan mencakup pemindaian kerentanan siber, secara "
        "konsisten dan berkelanjutan",
        "PADG 24/2024 Ps. 22(a)": "Akses logis dan fisik ke sistem aplikasi dan "
        "infrastruktur teknologi informasi dikelola",
        "PADG 24/2024 Ps. 22(b)": "Perubahan konfigurasi sistem aplikasi dan infrastruktur "
        "teknologi informasi dikelola",
        "PADG 24/2024 Ps. 23(c)": "Secure coding dalam pengembangan sistem aplikasi",
        "PADG 24/2024 Ps. 23(d)": "Patching dengan versi perangkat lunak terkini yang telah teruji",
        "PADG 24/2024 Ps. 23(e)": "Metode otentikasi dan otorisasi sesuai profil risiko siber",
        "PADG 24/2024 Ps. 24": "Data dan informasi diamankan di setiap tahap siklus "
        "hidupnya — diciptakan, disimpan, ditransmisikan, digunakan, dimusnahkan — dan "
        "ketentuan pelindungan data pribadi dipatuhi",
        "PADG 24/2024 Ps. 27(c)": "Hasil pemantauan akses didokumentasikan dan disimpan "
        "sebagai catatan akses",
        "PADG 24/2024 Ps. 29": "Sistem aplikasi, infrastruktur teknologi informasi, dan "
        "data dipindai kerentanan sibernya — dengan uji penetrasi atau asesmen kerentanan, "
        "menurut penjelasan Ps. 26 — dan pemindaian dievaluasi sedikitnya setahun sekali",
        "PBI 23/6/2021 Ps. 71": "Penyedia jasa pembayaran menjalani pengujian keamanan "
        "(penetration test) secara menyeluruh oleh auditor TI independen eksternal yang "
        "terdaftar, sedikitnya setahun sekali",
        "PBI 23/7/2021 Ps. 88": "Penyelenggara infrastruktur sistem pembayaran menjalani "
        "pengujian keamanan (penetration test) secara menyeluruh oleh auditor TI independen "
        "eksternal yang terdaftar, sedikitnya setahun sekali",
        "PADG 32/2025 Ps. 169(1)": "Penyedia jasa pembayaran dengan paket aktivitas 1 atau 2 "
        "menjalani audit teknologi informasi, dan pengujian keamanan (penetration test) "
        "secara menyeluruh (end-to-end), oleh auditor eksternal yang terdaftar di otoritas "
        "atau SRO; laporan pengujian disampaikan kepada Bank Indonesia paling lambat sepuluh "
        "hari kerja setelah selesai (Ps. 206)",
        "SNAP 1.0.2 §2.1.10": "API pembayaran diakses melalui TLS 1.3 (kelonggaran TLS 1.2 "
        "dengan cipher suite yang ditentukan berakhir 30 Juni 2026)",
        "SNAP 1.0.2 §2.1.5": "Access token diminta dengan permintaan bertanda tangan "
        "(X-SIGNATURE, SHA256withRSA) dan berumur pendek (900 detik untuk B2B)",
        "SNAP 1.0.2 §2.1.6": "Setiap permintaan transaksi membawa tanda tangan "
        "(X-SIGNATURE) atas metode, alamat, access token, isi, dan cap waktunya",
    },
    ASVS5: {
        "V1.2": "Pencegahan injeksi",
        "V1.3": "Sanitasi",
        "V1.4": "Memori, string, dan kode tidak terkelola",
        "V1.5": "Deserialisasi yang aman",
        "V2.2": "Validasi masukan",
        "V2.3": "Keamanan logika bisnis",
        "V2.4": "Anti-otomatisasi",
        "V3.2": "Penafsiran konten yang tidak dimaksudkan",
        "V3.3": "Pengaturan cookie",
        "V3.4": "Header mekanisme keamanan peramban",
        "V3.5": "Pemisahan asal (origin) di peramban",
        "V3.6": "Integritas sumber daya eksternal",
        "V3.7": "Pertimbangan keamanan peramban lainnya",
        "V4.1": "Keamanan layanan web secara umum",
        "V5.2": "Unggahan dan isi berkas",
        "V5.3": "Penyimpanan berkas",
        "V6": "Autentikasi",
        "V6.2": "Keamanan kata sandi",
        "V6.3": "Keamanan autentikasi secara umum",
        "V7.2": "Keamanan dasar manajemen sesi",
        "V7.3": "Batas waktu sesi",
        "V7.4": "Pengakhiran sesi",
        "V8.2": "Rancangan otorisasi secara umum",
        "V8.3": "Otorisasi tingkat operasi",
        "V9.1": "Sumber dan integritas token",
        "V11.3": "Algoritma enkripsi",
        "V11.4": "Hash dan fungsi berbasis hash",
        "V11.5": "Nilai acak",
        "V12.1": "Panduan umum keamanan TLS",
        "V12.2": "Komunikasi HTTPS dengan layanan yang menghadap ke luar",
        "V12.3": "Keamanan komunikasi antarlayanan secara umum",
        "V13.3": "Pengelolaan rahasia",
        "V13.4": "Kebocoran informasi yang tidak disengaja",
        "V14.2": "Pelindungan data secara umum",
        "V14.3": "Pelindungan data di sisi klien",
        "V15.2": "Arsitektur keamanan dan dependensi",
        "V16.2": "Pencatatan log secara umum",
        "V16.3": "Peristiwa keamanan",
        "V16.5": "Penanganan kesalahan",
    },
    BSSN: {
        "Ps. 25(4)": "Aplikasi SPBE diuji keamanannya setiap periode tertentu: persyaratan "
        "minimum yang belum diterapkan diidentifikasi, kode diperiksa dari kerawanan, "
        "pemindaian otomatis dan/atau pengujian penetrasi dilakukan, kerentanan dianalisis",
        "Ps. 26(a)": "Autentikasi: kata sandi dikelola dan diverifikasi di sisi server, "
        "panjang, kombinasi, dan masa berlakunya diatur, kesalahan pemasukan dibatasi, "
        "pemulihan, kata sandi tersimpan dirahasiakan, jalur komunikasi diamankan "
        "(prosedur: Ps. 27(1))",
        "Ps. 26(b)": "Manajemen sesi: pengendali sesi, token dibuat secara acak, kapan sesi "
        "berakhir, di mana token disimpan dan bagaimana dikirim (prosedur: Ps. 27(2))",
        "Ps. 26(c)": "Persyaratan kontrol akses: otorisasi pengguna ditetapkan untuk "
        "membatasi akses, antarmuka administrator diatur, token diverifikasi untuk "
        "informasi yang dikecualikan (prosedur: Ps. 27(3))",
        "Ps. 26(d)": "Validasi input: di sisi server, input yang tidak valid ditolak, data "
        "yang tidak dipercaya difilter, pelindungan dari konten skrip dan injeksi basis "
        "data (prosedur: Ps. 27(4))",
        "Ps. 26(e)": "Kriptografi: algoritma, modul, protokol, dan kunci sesuai ketentuan, "
        "data terenkripsi diautentikasi, kunci dikelola, angka acak dari generator "
        "kriptografi (prosedur: Ps. 27(5))",
        "Ps. 26(f)": "Penanganan eror dan pencatatan log: isi pesan kesalahan, pengecualian "
        "ditangani, informasi yang dikecualikan tidak masuk log, cakupan dan pelindungan "
        "log (prosedur: Ps. 27(6))",
        "Ps. 26(g)": "Proteksi data: informasi yang dikecualikan diidentifikasi, dilindungi "
        "dari akses tidak sah, dan disimpan dengan aman (prosedur: Ps. 27(7))",
        "Ps. 26(h)": "Keamanan komunikasi: komunikasi terenkripsi, jenis algoritma yang "
        "digunakan, sertifikat elektronik dari penyelenggara sertifikasi elektronik "
        "(prosedur: Ps. 27(8))",
        "Ps. 26(i)": "Pengendalian kode berbahaya: analisis kode, kode sumber dan pustaka "
        "bebas dari fungsi yang tidak diinginkan, pelindungan integritas, mekanisme "
        "pembaruan (prosedur: Ps. 27(9))",
        "Ps. 26(j)": "Logika bisnis: langkah dalam urutan dan waktu yang realistis, batasan "
        "dan validasi, pemantauan aktivitas tidak biasa, antiotomatisasi (prosedur: "
        "Ps. 27(10))",
        "Ps. 26(k)": "File: kuota unggahan, validasi file sesuai tipe konten yang "
        "diharapkan, pelindungan metadata file, pemindaian file yang tidak dipercaya, "
        "pengunduhan sesuai ekstensi (prosedur: Ps. 27(11))",
        "Ps. 26(l)": "Keamanan API dan web service: konfigurasi layanan, alamat yang tidak "
        "membuka celah, keputusan otorisasi, validasi skema, antiotomatisasi (prosedur: "
        "Ps. 27(12))",
        "Ps. 26(m)": "Keamanan konfigurasi: server dikonfigurasi sesuai rekomendasi, fitur, "
        "dokumentasi, dan sampel yang tidak diperlukan dihapus, integritas aset, respons "
        "dan konten yang aman (prosedur: Ps. 27(13))",
    },
    PDP: {
        "Ps. 35": "Pengendali melindungi dan memastikan keamanan data pribadi yang "
        "diprosesnya, dengan langkah teknis dan operasional sesuai risikonya",
        "Ps. 36": "Pengendali menjaga kerahasiaan data pribadi selama memprosesnya",
        "Ps. 38": "Pengendali melindungi data pribadi dari pemrosesan yang tidak sah",
        "Ps. 39": "Pengendali mencegah data pribadi diakses secara tidak sah, dengan sistem "
        "keamanan yang andal dan aman",
    },
}


def title(framework: str, control: str, lang: str = "en") -> str:
    """A control's title in ``lang`` ("" for one the catalog does not hold)."""
    english = compliance.CONTROLS.get(framework, {}).get(control, "")
    if lang == "id":
        return TITLES_ID.get(framework, {}).get(control, english)
    return english


def label(framework: str, lang: str = "en") -> str:
    """A framework's name in ``lang``."""
    fw = compliance.FRAMEWORKS.get(framework)
    if fw is None:
        return framework
    return LABELS_ID.get(framework, fw.label) if lang == "id" else fw.label
