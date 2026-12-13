"""The words of the firm's parts of a report, in English and Indonesian.

The strings of what reporting/firm.py puts in the dataset — the letterhead
and signature, a person's texts, the testers, the timeline, the statement of
what was covered, the limitations and who accepted which risk — and the
sentences made from them. Both renderers (html.py, docx_report.py) ask here,
so a PDF and a Word report say the same thing.

Every sentence is made from a figure the dataset already holds. Nothing is
counted here.
"""

from __future__ import annotations

from datetime import datetime

STRINGS: dict[str, dict[str, str]] = {
    # Whose document it is.
    "common.produced_with": {"en": "Produced with RiftScope", "id": "Dibuat dengan RiftScope"},
    "common.version": {"en": "Version", "id": "Versi"},
    "version.replaces": {
        "en": "replaces version {n} of {date}",
        "id": "menggantikan versi {n} tertanggal {date}",
    },
    "version.replaces_digest": {
        "en": "replaces version {n} of {date} (SHA-256 of that file: {digest})",
        "id": "menggantikan versi {n} tertanggal {date} (SHA-256 berkas tersebut: {digest})",
    },
    "draft.mark": {"en": "Draft", "id": "Draf"},
    "draft.header": {
        "en": "Draft — not released",
        "id": "Draf — belum dirilis",
    },
    # The letter that is a closure only when nothing is open.
    "title.status_letter": {"en": "Assessment Status Letter", "id": "Surat Status Penilaian"},
    "status.subject": {
        "en": "Subject: Status of the security assessment — {eng}",
        "id": "Perihal: Status penilaian keamanan — {eng}",
    },
    "closure.body1_firm": {
        "en": "This letter confirms that {firm} has completed the authorized security "
        "assessment of {org}, conducted under the project “{eng}” during {window}.",
        "id": "Surat ini mengonfirmasi bahwa {firm} telah menyelesaikan penilaian keamanan "
        "yang terotorisasi atas {org}, yang dilaksanakan dalam proyek “{eng}” selama {window}.",
    },
    "status.body1": {
        "en": "This letter states where the authorized security assessment of {org}, "
        "conducted under the project “{eng}” during {window}, stands at its date. It is not "
        "a closure: findings remain open.",
        "id": "Surat ini menyatakan posisi penilaian keamanan yang terotorisasi atas {org}, "
        "yang dilaksanakan dalam proyek “{eng}” selama {window}, pada tanggal surat ini. Surat "
        "ini bukan penutupan: masih ada temuan yang terbuka.",
    },
    "status.body1_firm": {
        "en": "This letter states where the authorized security assessment of {org} stands "
        "at its date. {firm} conducted it under the project “{eng}” during {window}. It is "
        "not a closure: findings remain open.",
        "id": "Surat ini menyatakan posisi penilaian keamanan yang terotorisasi atas {org} "
        "pada tanggal surat ini. {firm} melaksanakannya dalam proyek “{eng}” selama {window}. "
        "Surat ini bukan penutupan: masih ada temuan yang terbuka.",
    },
    "closure.body3_destructive": {
        "en": "All testing was conducted against ownership-verified targets within the "
        "authorized window and was scope-enforced throughout. Tests that change state on a "
        "target ran only where the Rules of Engagement authorize destructive testing and a "
        "person approved the scan for it.",
        "id": "Seluruh pengujian dilakukan terhadap target yang kepemilikannya terverifikasi "
        "dalam jendela yang diotorisasi dan dibatasi ruang lingkupnya sepanjang waktu. "
        "Pengujian yang mengubah keadaan target hanya dijalankan jika Rules of Engagement "
        "mengizinkan pengujian destruktif dan seseorang menyetujui pemindaian untuk itu.",
    },
    "closure.open": {"en": "Open", "id": "Terbuka"},
    "closure.signed_for": {"en": "For {firm}", "id": "Untuk dan atas nama {firm}"},
    # Who accepted which risk.
    "sec.acceptances": {"en": "Accepted risks", "id": "Risiko yang diterima"},
    "accept.text": {
        "en": "Each of these findings is formally risk-accepted. The table names who "
        "accepted it and in what capacity, as recorded in the product, and, where one was "
        "recorded, the person it was accepted on behalf of.",
        "id": "Setiap temuan berikut diterima sebagai risiko secara formal. Tabel menyebutkan "
        "siapa yang menerimanya dan dalam kapasitas apa, sebagaimana tercatat dalam produk, "
        "serta pihak yang diwakili, bila ada yang dicatat.",
    },
    "accept.col.by": {"en": "Accepted by", "id": "Diterima oleh"},
    "accept.col.behalf": {"en": "On behalf of", "id": "Atas nama"},
    "accept.col.when": {"en": "Accepted on", "id": "Diterima pada"},
    "accept.col.until": {"en": "Until", "id": "Hingga"},
    "accept.docs.head": {
        "en": "Signed acceptances on file",
        "id": "Dokumen penerimaan bertanda tangan yang tersimpan",
    },
    "accept.docs.text": {
        "en": (
            "A document in which the client accepts the risk, as it was put on file. It is "
            "named here by its SHA-256 so that a copy can be compared with it. It was not "
            "examined as evidence of the finding, and whose signature it carries was not "
            "verified by this report."
        ),
        "id": (
            "Dokumen tempat klien menerima risiko, sebagaimana disimpan. Dokumen disebut di "
            "sini dengan SHA-256-nya agar salinannya dapat dibandingkan. Dokumen ini tidak "
            "diperiksa sebagai bukti temuan, dan tanda tangan di dalamnya tidak diverifikasi "
            "oleh laporan ini."
        ),
    },
    "accept.docs.col.file": {"en": "Document", "id": "Dokumen"},
    "accept.docs.col.since": {"en": "On file since", "id": "Tersimpan sejak"},
    "accept.lead": {"en": "Of the risk acceptances:", "id": "Dari penerimaan risiko tersebut:"},
    "accept.by": {
        "en": "{n} accepted by {name} ({role}).",
        "id": "{n} diterima oleh {name} ({role}).",
    },
    "accept.client": {
        "en": "{n} accepted by the client, in the person of {client}, as stated to {name} "
        "({role}), who recorded it.",
        "id": "{n} diterima oleh klien, melalui {client}, sebagaimana disampaikan kepada "
        "{name} ({role}) yang mencatatnya.",
    },
    "accept.client_only": {
        "en": "{n} accepted by the client, in the person of {client}.",
        "id": "{n} diterima oleh klien, melalui {client}.",
    },
    "accept.unknown": {
        "en": "{n} with no accepting person on record.",
        "id": "{n} tanpa catatan siapa yang menerimanya.",
    },
    # What a person wrote.
    "sec.exec_summary": {"en": "Executive summary", "id": "Ringkasan eksekutif"},
    "sec.conclusion": {"en": "Conclusion", "id": "Kesimpulan"},
    "sec.limitations": {"en": "Limitations", "id": "Keterbatasan"},
    "written.by": {"en": "Written by {name}, {date}", "id": "Ditulis oleh {name}, {date}"},
    # Limitations, from the engine's records.
    "lim.engine": {
        "en": "From the engine's records",
        "id": "Dari catatan mesin pemindai",
    },
    "lim.engine_text": {
        "en": "What the engine's own records say was not tested. Each figure is the one the "
        "method paragraph, the coverage table or the test coverage appendix of this report "
        "states.",
        "id": "Apa yang menurut catatan mesin pemindai sendiri tidak diuji. Setiap angka "
        "adalah angka yang dinyatakan paragraf metode, tabel cakupan, atau lampiran cakupan "
        "pengujian laporan ini.",
    },
    "lim.scope": {
        "en": "The report covers {n} of the {m} targets registered in the project; the "
        "others are not part of it.",
        "id": "Laporan ini mencakup {n} dari {m} target yang terdaftar dalam proyek; target "
        "lainnya tidak termasuk.",
    },
    "lim.none_scanned": {
        "en": "No scan completed for {n} target(s) of the report: {hosts}.",
        "id": "Tidak ada pemindaian yang selesai untuk {n} target laporan ini: {hosts}.",
    },
    "lim.incomplete": {
        "en": "The tests of {n} target(s) did not run to the end: {hosts}.",
        "id": "Pengujian atas {n} target tidak berjalan sampai selesai: {hosts}.",
    },
    "lim.places": {
        "en": "Of {known} place(s) a value can be put in, {n} were not tested.",
        "id": "Dari {known} tempat yang dapat diisi nilai, {n} tidak diuji.",
    },
    "lim.cases": {
        "en": "Of the method's test cases across the targets, {not_tested} were not tested, "
        "{incomplete} did not finish and {person} are left to a person.",
        "id": "Dari kasus uji metode pada seluruh target, {not_tested} tidak diuji, "
        "{incomplete} tidak selesai, dan {person} menjadi tugas orang.",
    },
    "lim.design": {
        "en": "Of the rules the design documents state, {n} were not tested and {person} are "
        "left to a person.",
        "id": "Dari aturan yang dinyatakan dokumen desain, {n} tidak diuji dan {person} "
        "menjadi tugas orang.",
    },
    "lim.leads": {
        "en": "{n} lead(s) an engine reported without being sure were not reviewed by a person.",
        "id": "{n} petunjuk yang dilaporkan mesin pemindai tanpa keyakinan penuh belum "
        "ditinjau oleh seseorang.",
    },
    "lim.not_observed": {
        "en": "{n} finding(s) reported earlier were not seen by the latest scan and have not "
        "been verified as fixed.",
        "id": "{n} temuan yang dilaporkan sebelumnya tidak terlihat pada pemindaian terakhir "
        "dan belum diverifikasi telah diperbaiki.",
    },
    "lim.nothing": {
        "en": "The engine's records hold nothing that was planned and not tested. That is a "
        "statement about the scans, not about what no scan tests.",
        "id": "Catatan mesin pemindai tidak memuat hal yang direncanakan tetapi tidak diuji. "
        "Ini pernyataan tentang pemindaian, bukan tentang hal yang tidak diuji pemindaian "
        "mana pun.",
    },
    # The statement of what was covered against the scope.
    "sec.totality": {"en": "Statement of coverage", "id": "Pernyataan cakupan"},
    "tot.all": {
        "en": "This report covers every target registered in the project ({m}).",
        "id": "Laporan ini mencakup setiap target yang terdaftar dalam proyek ({m}).",
    },
    "tot.some": {
        "en": "This report covers {n} of the {m} targets registered in the project.",
        "id": "Laporan ini mencakup {n} dari {m} target yang terdaftar dalam proyek.",
    },
    "tot.text": {
        "en": "For each target: whether the tests of its latest run ran to the end, and how "
        "the test cases of the method stand. A case left to a person is one no scan tests; "
        "the test coverage appendix names each.",
        "id": "Untuk setiap target: apakah pengujian pada putaran terakhirnya berjalan sampai "
        "selesai, dan posisi kasus uji metode. Kasus yang menjadi tugas orang adalah kasus "
        "yang tidak diuji pemindaian mana pun; lampiran cakupan pengujian menyebutkannya "
        "satu per satu.",
    },
    "tot.col.tests": {"en": "Tests", "id": "Pengujian"},
    "tot.col.tested": {"en": "Tested", "id": "Diuji"},
    "tot.col.found": {"en": "Found", "id": "Temuan"},
    "tot.col.unfinished": {"en": "Not finished", "id": "Tidak selesai"},
    "tot.col.not_tested": {"en": "Not tested", "id": "Tidak diuji"},
    "tot.col.person": {"en": "Left to a person", "id": "Tugas orang"},
    "tot.state.complete": {"en": "Ran to the end", "id": "Berjalan sampai selesai"},
    "tot.state.incomplete": {"en": "Did not run to the end", "id": "Tidak sampai selesai"},
    "tot.state.none": {"en": "No completed scan", "id": "Belum ada pemindaian selesai"},
    # Testers.
    "sec.testers": {"en": "Testers", "id": "Penguji"},
    "testers.name": {"en": "Name", "id": "Nama"},
    "testers.role": {"en": "Role in the test", "id": "Peran dalam pengujian"},
    "testers.qualifications": {"en": "Qualifications", "id": "Kualifikasi"},
    "n.tester.one": {"en": "{n} tester", "id": "{n} penguji"},
    "n.tester.many": {"en": "{n} testers", "id": "{n} penguji"},
    # Timeline.
    "sec.timeline": {"en": "Timeline of activity", "id": "Linimasa kegiatan"},
    "n.entry.one": {"en": "{n} entry", "id": "{n} entri"},
    "n.entry.many": {"en": "{n} entries", "id": "{n} entri"},
    "tl.text": {
        "en": "From the audit log: what was done, when (UTC) and by whom. One line an event.",
        "id": "Dari log audit: apa yang dilakukan, kapan (UTC), dan oleh siapa. Satu baris "
        "untuk satu peristiwa.",
    },
    "tl.left_out": {
        "en": "{n} earlier entries are not listed here; the audit log holds them.",
        "id": "{n} entri yang lebih lama tidak dicantumkan di sini; log audit menyimpannya.",
    },
    # Standards and versions (app/mappings.py).
    "sec.standards": {"en": "Standards and versions", "id": "Standar dan versi"},
    "n.standard.one": {"en": "{n} standard", "id": "{n} standar"},
    "n.standard.many": {"en": "{n} standards", "id": "{n} standar"},
    "n.method.one": {"en": "{n} method", "id": "{n} metode"},
    "n.method.many": {"en": "{n} methods", "id": "{n} metode"},
    "std.text": {
        "en": "Every standard this report refers to, in the version it used. A finding's "
        "mapping says which item of a standard the finding bears on, as it was filed when "
        "the finding was stored or last filed again. It does not say that the system meets "
        "the standard.",
        "id": "Setiap standar yang dirujuk laporan ini, dalam versi yang digunakan. Pemetaan "
        "sebuah temuan menyatakan butir standar mana yang terkait dengan temuan itu, "
        "sebagaimana dicatat saat temuan disimpan atau terakhir dicatat ulang. Pemetaan "
        "tidak menyatakan bahwa sistem memenuhi standar tersebut.",
    },
    "std.col.standard": {"en": "Standard", "id": "Standar"},
    "std.col.version": {"en": "Version", "id": "Versi"},
    "std.col.findings": {"en": "Findings mapped", "id": "Temuan dipetakan"},
    "std.col.source": {"en": "Source", "id": "Sumber"},
    "std.counted_by": {
        "en": "The Top 10 table of this report counts by this list.",
        "id": "Tabel Top 10 laporan ini dihitung menurut daftar ini.",
    },
    "std.held_to": {
        "en": "A framework this project is held to.",
        "id": "Kerangka yang berlaku bagi proyek ini.",
    },
    "std.computed": {
        "en": "{n} not on record: worked out when this report was generated",
        "id": "{n} tidak tercatat: ditentukan saat laporan ini dibuat",
    },
    "std.retrieved": {"en": "read {date}", "id": "dibaca {date}"},
    "std.digest": {
        "en": "SHA-256 of the list as shipped: {digest}",
        "id": "SHA-256 daftar sebagaimana disertakan: {digest}",
    },
    "std.as_of": {"en": "scores as of {date}", "id": "skor per {date}"},
    "std.note.cwe": {
        "en": "Identifiers as the checks and people filed them, read against this "
        "version of the list.",
        "id": "Pengenal sebagaimana dicatat oleh pemeriksaan dan orang, dibaca terhadap "
        "versi daftar ini.",
    },
    "std.cwe.not_in_list": {
        "en": "{n} of them carry an identifier this version does not hold.",
        "id": "{n} di antaranya memuat pengenal yang tidak ada dalam versi ini.",
    },
    "std.cwe.not_for_classifying": {
        "en": "{n} carry an identifier the list does not allow for classifying a "
        "vulnerability (a grouping, a view, or a deprecated or prohibited entry).",
        "id": "{n} memuat pengenal yang menurut daftar tidak boleh dipakai untuk "
        "mengklasifikasikan kerentanan (pengelompokan, tampilan, atau entri yang sudah "
        "tidak dipakai atau dilarang).",
    },
    "std.note.epss": {
        "en": "Scores as the findings keep them; the feed that gave them did not say "
        "which version of the model scored them.",
        "id": "Skor sebagaimana disimpan pada temuan; umpan data yang memberikannya tidak "
        "menyebutkan versi model yang menghitungnya.",
    },
    "std.note.epss.versioned": {
        "en": "Scores as the findings keep them, made by the model version shown. Each "
        "finding says the day its score is as of.",
        "id": "Skor sebagaimana disimpan pada temuan, dihitung oleh versi model yang "
        "ditunjukkan. Tiap temuan menyebutkan tanggal skornya.",
    },
    "std.note.mitre_attack": {
        "en": "What an adversary could do with the weakness that was found, by the "
        "crosswalk named below. It does not say that anyone did.",
        "id": "Apa yang dapat dilakukan penyerang dengan kelemahan yang ditemukan, menurut "
        "tabel padanan yang disebut di bawah. Bukan pernyataan bahwa hal itu telah dilakukan.",
    },
    "std.note.riftscope_attack_crosswalk": {
        "en": "From a class of weakness to ATT&CK techniques. MITRE publishes no such "
        "table: this one is this product's own, with a reason for each entry.",
        "id": "Dari kelas kelemahan ke teknik ATT&CK. MITRE tidak menerbitkan tabel "
        "semacam itu: tabel ini milik produk ini sendiri, dengan alasan untuk tiap entri.",
    },
    "std.note.riftscope_top10_choices": {
        "en": "Not OWASP's table: this product's own choices where the lists leave a "
        "question open, each with its reason. How a category of one edition is carried on "
        "in the next, and the entry of the API list for a weakness its pages do not settle.",
        "id": "Bukan tabel OWASP: pilihan produk ini sendiri ketika daftar tidak "
        "menentukannya, masing-masing dengan alasannya. Cara kategori suatu edisi "
        "diteruskan ke edisi berikutnya, dan entri daftar API untuk kelemahan yang tidak "
        "ditetapkan oleh halamannya.",
    },
    "std.note.riftscope_weakness_classes": {
        "en": "Not a standard's table: this product's own list of which controls a class "
        "of weakness bears on. It proposes; a mapping is on a finding only where a person "
        "approved it.",
        "id": "Bukan tabel suatu standar: daftar produk ini sendiri tentang kontrol mana "
        "yang terkait dengan suatu kelas kelemahan. Daftar ini mengusulkan; pemetaan ada "
        "pada temuan hanya jika disetujui seseorang.",
    },
    "std.note.owasp_wstg": {
        "en": "The cases of the test coverage section. Which case a finding belongs to is "
        "worked out when the report is generated, not stored.",
        "id": "Kasus pada bagian cakupan pengujian. Kasus yang terkait dengan sebuah temuan "
        "ditentukan saat laporan dibuat, tidak disimpan.",
    },
    "std.note.owasp_llm_top10": {
        "en": "The list names no weakness for its entries. A finding is filed under an entry "
        "by this product's own table, and its mapping says so.",
        "id": "Daftar ini tidak menyebut kelemahan untuk entrinya. Temuan dicatat pada suatu "
        "entri berdasarkan tabel produk ini sendiri, dan pemetaannya menyatakan hal itu.",
    },
    "std.note.owasp_agentic_top10": {
        "en": "The list names no weakness for its entries. A finding is filed under an entry "
        "only where the check that filed it observed what an agent did, by this product's "
        "own table, and its mapping says so.",
        "id": "Daftar ini tidak menyebut kelemahan untuk entrinya. Temuan dicatat pada suatu "
        "entri hanya jika pemeriksaan yang mencatatnya mengamati apa yang dilakukan agen, "
        "berdasarkan tabel produk ini sendiri, dan pemetaannya menyatakan hal itu.",
    },
    "std.note.owasp_aitg": {
        "en": "A finding is filed under a test of the guide by the check that filed it. "
        "Each such check carries out a part of its test from outside the application, "
        "never the whole test; the tests no check is named for are a person's.",
        "id": "Temuan dicatat pada suatu pengujian dalam panduan berdasarkan pemeriksaan "
        "yang mencatatnya. Setiap pemeriksaan itu melaksanakan sebagian pengujiannya dari "
        "luar aplikasi, tidak pernah seluruhnya; pengujian yang tidak disebut untuk "
        "pemeriksaan mana pun adalah tugas orang.",
    },
    "std.note.riftscope_ai_lists": {
        "en": "Not OWASP's table: the lists for AI applications cite no weakness, so which "
        "weakness is filed under which entry — and, where the weakness alone does not say, "
        "which check is filed under which entry or test of the guide — is this product's "
        "own choice, each with its reason.",
        "id": "Bukan tabel OWASP: daftar untuk aplikasi AI tidak menyebut kelemahan, sehingga "
        "kelemahan mana yang dicatat pada entri mana — dan, jika kelemahan saja tidak "
        "menentukannya, pemeriksaan mana yang dicatat pada entri atau pengujian mana dalam "
        "panduan — adalah pilihan produk ini sendiri, masing-masing dengan alasannya.",
    },
    "std.note.riftscope_test_sources": {
        "en": "Not a standard's table: this product's own reading of which of its checks "
        "test which case, and how far. In the coverage section, tested means by those "
        "checks, of the places a scan reached.",
        "id": "Bukan tabel suatu standar: pembacaan produk ini sendiri tentang pemeriksaan "
        "mana yang menguji kasus mana, dan sejauh apa. Pada bagian cakupan, teruji berarti "
        "oleh pemeriksaan tersebut, pada tempat yang dijangkau pemindaian.",
    },
    "std.note.iso_27001": {
        "en": "Annex A of the 2022 edition. Amendment 1:2024 to the standard was not read "
        "for this list: whether it bears on Annex A is for a holder of the standard to check.",
        "id": "Lampiran A edisi 2022. Amandemen 1:2024 atas standar ini tidak dibaca untuk "
        "daftar ini: apakah amandemen itu menyangkut Lampiran A perlu diperiksa oleh pemegang "
        "standar.",
    },
    "std.note.ptes": {
        "en": "A method the report names. Only its section names are carried; which of "
        "them this engagement's records show is in the section on methods.",
        "id": "Metode yang disebut laporan ini. Hanya nama bagiannya yang dimuat; bagian "
        "mana yang ditunjukkan catatan penugasan ini ada pada bagian tentang metode.",
    },
    "std.note.nist_sp_800_115": {
        "en": "A method the report names, by the four phases of its section 5.2.1. Which "
        "of them this engagement's records show is in the section on methods.",
        "id": "Metode yang disebut laporan ini, menurut empat fase pada bagian 5.2.1. Fase "
        "mana yang ditunjukkan catatan penugasan ini ada pada bagian tentang metode.",
    },
    "std.note.riftscope_method_phases": {
        "en": "Not a publisher's table: this product's own reading of which records of an "
        "engagement count toward which phase of a method.",
        "id": "Bukan tabel penerbit: pembacaan produk ini sendiri tentang catatan penugasan "
        "mana yang dihitung untuk fase mana dari suatu metode.",
    },
    "std.note.riftscope_engagement_provisions": {
        "en": "Not a publisher's table: this product's own reading of which records of an "
        "engagement bear on a provision about the test itself.",
        "id": "Bukan tabel penerbit: pembacaan produk ini sendiri tentang catatan penugasan "
        "mana yang berkaitan dengan ketentuan tentang pengujian itu sendiri.",
    },
    # The cryptographic inventory (app/crypto_inventory.py).
    "std.note.nist_ir_8547": {
        "en": "What the cryptographic inventory says of each algorithm it lists: its "
        "Tables 2 to 5, row for row. An inventory for migration planning, not a rating.",
        "id": "Apa yang dinyatakan inventaris kriptografi tentang setiap algoritma yang "
        "dicantumkannya: Tabel 2 sampai 5, baris demi baris. Inventaris untuk perencanaan "
        "migrasi, bukan penilaian.",
    },
    "std.note.riftscope_crypto_names": {
        "en": "Not a publisher's table: this product's own reading of which name a protocol "
        "uses (a TLS group, a certificate's algorithm, a token's alg, an SSH method) falls "
        "under which row of NIST IR 8547, with the registries it was read from.",
        "id": "Bukan tabel penerbit: pembacaan produk ini sendiri tentang nama yang dipakai "
        "suatu protokol (grup TLS, algoritma sertifikat, alg token, metode SSH) yang termasuk "
        "dalam baris NIST IR 8547 tertentu, beserta registri tempat nama itu dibaca.",
    },
    # Provisions about the test itself (app/provisions.py).
    "sec.provisions": {
        "en": "Provisions about the test itself",
        "id": "Ketentuan tentang pengujian itu sendiri",
    },
    "provisions.text": {
        "en": "Some provisions of the frameworks this project is held to are about the test "
        "and not about a weakness. For each, what the records of this engagement show. A "
        "row says that the records bear on a provision; whether the entity meets the "
        "provision is an assessor's to judge, and this report does not state it.",
        "id": "Beberapa ketentuan dari kerangka kerja yang berlaku bagi proyek ini mengatur "
        "pengujiannya, bukan kelemahan. Untuk tiap ketentuan, apa yang ditunjukkan catatan "
        "penugasan ini. Suatu baris menyatakan bahwa catatan berkaitan dengan ketentuan; "
        "apakah entitas memenuhi ketentuan itu dinilai oleh asesor, dan laporan ini tidak "
        "menyatakannya.",
    },
    "provisions.col.provision": {"en": "Provision", "id": "Ketentuan"},
    "provisions.ours": {
        "en": "(this product's description, not the standard's text)",
        "id": "(uraian produk ini, bukan teks standar)",
    },
    "methods.state.person": {"en": "For a person to state", "id": "Untuk dinyatakan orang"},
    # The methods a report names and which of their phases the records show
    # (app/methods.py).
    "sec.methods": {"en": "Methods and their phases", "id": "Metode dan fasenya"},
    "methods.text": {
        "en": "The methods this assessment names, and for each of their phases what the "
        "records of this engagement show. A phase is stated as carried out only where a "
        "record of it exists; work done outside the product is not on record here unless "
        "a person wrote it into this report. Naming a method does not state that it was "
        "followed in full: the last column says what the product leaves undone in a phase.",
        "id": "Metode yang disebut penilaian ini, dan untuk setiap fasenya apa yang "
        "ditunjukkan catatan penugasan ini. Suatu fase dinyatakan dilakukan hanya bila ada "
        "catatannya; pekerjaan di luar produk tidak tercatat di sini kecuali ditulis "
        "seseorang ke dalam laporan ini. Menyebut suatu metode bukan pernyataan bahwa "
        "metode itu diikuti sepenuhnya: kolom terakhir menyatakan apa yang tidak dikerjakan "
        "produk dalam suatu fase.",
    },
    "methods.col.phase": {"en": "Phase", "id": "Fase"},
    "methods.col.state": {"en": "In this engagement", "id": "Dalam penugasan ini"},
    "methods.col.records": {"en": "On record", "id": "Tercatat"},
    "methods.col.limit": {"en": "How far the product goes", "id": "Sejauh mana produk bekerja"},
    "methods.state.on_record": {"en": "Carried out", "id": "Dilakukan"},
    "methods.state.in_part": {"en": "Carried out in part", "id": "Dilakukan sebagian"},
    "methods.state.no_record": {"en": "Nothing on record", "id": "Tidak ada catatan"},
    "methods.state.not_done": {"en": "Not done", "id": "Tidak dilakukan"},
    "methods.section": {"en": "section {section}", "id": "bagian {section}"},
    "tl.when": {"en": "When (UTC)", "id": "Waktu (UTC)"},
    "tl.what": {"en": "Event", "id": "Peristiwa"},
    "tl.who": {"en": "By", "id": "Oleh"},
    "tl.project.roe_upload": {
        "en": "Rules of Engagement uploaded",
        "id": "Rules of Engagement diunggah",
    },
    "tl.project.activate": {"en": "Project activated", "id": "Proyek diaktifkan"},
    "tl.project.close": {"en": "Project closed", "id": "Proyek ditutup"},
    "tl.project.destructive_authorize": {
        "en": "Destructive testing authorized",
        "id": "Pengujian destruktif diotorisasi",
    },
    "tl.project.destructive_revoke": {
        "en": "Authorization of destructive testing withdrawn",
        "id": "Otorisasi pengujian destruktif dicabut",
    },
    "tl.verified": {
        "en": "Ownership verified ({method})",
        "id": "Kepemilikan terverifikasi ({method})",
    },
    "tl.method.dns_txt": {"en": "DNS record", "id": "catatan DNS"},
    "tl.method.well_known": {"en": "file on the site", "id": "berkas pada situs"},
    "tl.target.verify.letter_approve": {
        "en": "Ownership verified (signed letter approved)",
        "id": "Kepemilikan terverifikasi (surat bertanda tangan disetujui)",
    },
    "tl.target.verification_revoke": {
        "en": "Ownership verification revoked",
        "id": "Verifikasi kepemilikan dicabut",
    },
    "tl.pentest.start": {"en": "Pentest started", "id": "Pentest dimulai"},
    "tl.pentest.close": {"en": "Pentest closed", "id": "Pentest ditutup"},
    "tl.engagement.approve": {
        "en": "Engagement approved: its rounds may start within its limits",
        "id": "Engagement disetujui: putarannya boleh dimulai dalam batasnya",
    },
    "tl.scan.plan": {"en": "Scan planned ({profile})", "id": "Pemindaian direncanakan ({profile})"},
    "tl.scan.plan_destructive": {
        "en": "Scan planned ({profile}), with tests that change the target",
        "id": "Pemindaian direncanakan ({profile}), dengan pengujian yang mengubah target",
    },
    "tl.scan.approve": {"en": "Scan approved", "id": "Pemindaian disetujui"},
    "tl.scan.reject": {"en": "Scan plan rejected", "id": "Rencana pemindaian ditolak"},
    "tl.scan.scheduled": {
        "en": "Scan started by its schedule",
        "id": "Pemindaian dimulai oleh jadwalnya",
    },
    "tl.scan.completed": {
        "en": "Scan run to the end ({requests} requests)",
        "id": "Pemindaian berjalan sampai selesai ({requests} permintaan)",
    },
    "tl.scan.partial": {
        "en": "Scan ended before all of its tests finished ({requests} requests)",
        "id": "Pemindaian berakhir sebelum semua pengujiannya selesai ({requests} permintaan)",
    },
    "tl.scan.failed": {"en": "Scan failed", "id": "Pemindaian gagal"},
    "tl.scan.killed": {
        "en": "Scan stopped ({requests} requests)",
        "id": "Pemindaian dihentikan ({requests} permintaan)",
    },
    "tl.scan.cancelled": {"en": "Scan cancelled", "id": "Pemindaian dibatalkan"},
    "tl.scan.ended": {"en": "Scan ended", "id": "Pemindaian berakhir"},
    "tl.scan.stop": {"en": "Stop of the scan asked for", "id": "Penghentian pemindaian diminta"},
    "tl.scan.interrupted": {
        "en": "Scan interrupted: its executor was lost",
        "id": "Pemindaian terputus: pelaksananya hilang",
    },
    "tl.finding.retest_start": {
        "en": "Retest of a finding started",
        "id": "Uji ulang sebuah temuan dimulai",
    },
    "tl.retest.reproduced": {
        "en": "Retest ended: the finding was seen again",
        "id": "Uji ulang selesai: temuan terlihat lagi",
    },
    "tl.retest.not_reproduced": {
        "en": "Retest ended: the finding was not seen again",
        "id": "Uji ulang selesai: temuan tidak terlihat lagi",
    },
    "tl.retest.undecided": {
        "en": "Retest ended without deciding",
        "id": "Uji ulang selesai tanpa keputusan",
    },
}


def _t(lang: str, key: str, **fmt: object) -> str:
    from app.reporting.i18n import t

    return t(lang, key, **fmt)


def firm_name(dataset: dict) -> str:
    """The testing firm's name as the report carries it, or ""."""
    return str((dataset.get("identity") or {}).get("firm_name") or "")


def marking(dataset: dict, lang: str) -> str:
    """The confidentiality marking: the firm's own, or the built-in word."""
    own = str((dataset.get("identity") or {}).get("confidentiality") or "").strip()
    return own or _t(lang, "common.confidential")


def footer(dataset: dict, lang: str) -> str:
    """The running footer: the firm's name before the standing sentence."""
    firm = firm_name(dataset)
    line = _t(lang, "common.footer")
    return f"{firm} · {line}" if firm else line


def is_closure(stats: dict) -> bool:
    """Whether a letter about these findings is a closure: none is open."""
    return int(stats.get("open", 0)) == 0


def title_for(lang: str, kind: str, stats: dict) -> str:
    """A report's title. The letter is headed for what it is: a closure
    letter only when no finding remains open, a status letter otherwise."""
    if kind == "closure" and not is_closure(stats):
        return _t(lang, "title.status_letter")
    return _t(lang, f"title.{kind}")


def letter_subject(lang: str, stats: dict, project_name: str) -> str:
    key = "closure.subject" if is_closure(stats) else "status.subject"
    return _t(lang, key, eng=project_name)


def letter_opening(dataset: dict, lang: str, window: str) -> str:
    """The letter's first paragraph: who assessed what, and — while findings
    are open — that this is not a closure. With no firm named, nobody is said
    to have conducted the assessment."""
    eng = dataset["project"]
    firm = firm_name(dataset)
    key = "closure.body1" if is_closure(dataset["stats"]) else "status.body1"
    if firm:
        key += "_firm"
    return _t(lang, key, firm=firm, org=eng["organization"], eng=eng["name"], window=window)


def letter_method(dataset: dict, lang: str) -> str:
    """The letter's sentence about how the testing was held to its limits.
    "Non-destructive" is said only where no scan carried the destructive
    authorization, as in the method paragraph."""
    destructive = (dataset.get("coverage") or {}).get("destructive")
    return _t(lang, "closure.body3_destructive" if destructive else "closure.body3")


def capacity(entry: dict, firm: str = "") -> str:
    """In what capacity a risk was accepted: the accepting account's role,
    and whose it is where the firm is named."""
    role = entry.get("capacity") or ""
    return f"{role}, {firm}" if role and firm else role


def acceptance_text(lang: str, acceptances: list[dict] | None, firm: str = "") -> str:
    """Who accepted the accepted risks, in sentences. "By the client" is said
    only of an acceptance recorded as made on behalf of a person of the
    client's; every other one names the account that accepted and its role."""
    if not acceptances:
        return ""
    groups: dict[tuple[str, str, str], int] = {}
    for a in acceptances:
        key = (a.get("accepted_by") or "", capacity(a, firm), a.get("on_behalf_of") or "")
        groups[key] = groups.get(key, 0) + 1
    parts = [_t(lang, "accept.lead")]
    for (name, role, client), n in groups.items():
        if client and name:
            parts.append(_t(lang, "accept.client", n=n, client=client, name=name, role=role))
        elif client:
            parts.append(_t(lang, "accept.client_only", n=n, client=client))
        elif name:
            parts.append(_t(lang, "accept.by", n=n, name=name, role=role))
        else:
            parts.append(_t(lang, "accept.unknown", n=n))
    return " ".join(parts)


def version_line(dataset: dict, lang: str, fmt_date) -> str:
    """ "2 · replaces version 1 of 12 Nov 2026", or "" before versions."""
    meta = dataset.get("meta") or {}
    version = meta.get("report_version")
    if not version:
        return ""
    line = str(version)
    replaced = meta.get("replaces")
    if replaced:
        # A file cannot print its own digest; it can print that of the
        # version it replaces, so each issue names exactly what it follows.
        digest = replaced.get("sha256") or ""
        line += " · " + _t(
            lang,
            "version.replaces_digest" if digest else "version.replaces",
            n=replaced.get("version"),
            date=fmt_date(replaced.get("generated_at")),
            **({"digest": digest} if digest else {}),
        )
    return line


def written_mark(lang: str, piece: dict, fmt_date) -> str:
    """The line under a text a person wrote: who, and when it was saved."""
    return _t(lang, "written.by", name=piece.get("by") or "—", date=fmt_date(piece.get("at")))


def paragraphs(text: str) -> list[str]:
    """A person's text as paragraphs: split at empty lines; a single line
    break stays inside its paragraph."""
    return [p.strip() for p in text.replace("\r\n", "\n").split("\n\n") if p.strip()]


def methods_tables(dataset: dict, lang: str) -> list[dict]:
    """The methods a report names, as both formats print them: per method a
    title and one row a phase, each with its name, how it stands, the records
    it stands on and how far the product goes in it."""
    out = []
    for method in dataset.get("methods") or []:
        rows = []
        for phase in method["phases"]:
            name = phase["name"]
            if phase.get("section"):
                name += f" ({_t(lang, 'methods.section', section=phase['section'])})"
            rows.append(
                {
                    "phase": name,
                    "state_key": phase["state"],
                    "state": _t(lang, "methods.state." + phase["state"]),
                    "records": "; ".join(r["text"] for r in phase["records"]) or "—",
                    "limit": phase["limit"],
                }
            )
        out.append({"title": method["title"], "rows": rows})
    return out


def provisions_tables(dataset: dict, lang: str) -> list[dict]:
    """The provisions about the test itself, as both formats print them: per
    framework a title and one row a provision, each with its identifier and
    subject, how it stands, the records it stands on and what is left to the
    entity. A subject that is this product's description says so."""
    out = []
    for framework in dataset.get("engagement_provisions") or []:
        rows = []
        for row in framework["provisions"]:
            subject = row["subject"]
            if row["subject_is"] == "ours":
                subject += " " + _t(lang, "provisions.ours")
            rows.append(
                {
                    "provision": f"{framework['short']} {row['provision']}",
                    "subject": subject,
                    "state_key": row["state"],
                    "state": _t(lang, "methods.state." + row["state"]),
                    "records": "; ".join(r["text"] for r in row["records"]) or "—",
                    "limit": row["limit"],
                }
            )
        out.append({"title": framework["title"], "rows": rows})
    return out


def totality_line(dataset: dict, lang: str) -> str:
    scope = dataset.get("scope") or {}
    n, m = scope.get("targets_in_report", 0), scope.get("targets_in_project", 0)
    return _t(lang, "tot.all" if scope.get("all_targets", True) else "tot.some", n=n, m=m)


def case_counts(cases: dict | None) -> dict[str, int] | None:
    """The method's cases of one target in the five figures the statement
    prints, from the coverage matrix's own summary."""
    if not cases:
        return None
    return {
        "tested": cases.get("tested", 0) + cases.get("by_hand", 0) + cases.get("partly", 0),
        "found": cases.get("finding", 0),
        "unfinished": cases.get("incomplete", 0),
        "not_tested": cases.get("not_tested", 0),
        "person": cases.get("person", 0),
    }


def limitation_lines(dataset: dict, lang: str) -> list[str]:
    """What the engine's records say was not tested, one sentence a kind.
    Every figure is one another part of the report states: the scope, the
    statement of coverage, the method paragraph's places and design rules,
    the coverage matrix's summaries, and the counts of leads and of findings
    the latest scan did not see."""
    lines: list[str] = []
    scope = dataset.get("scope") or {}
    if scope and not scope.get("all_targets", True):
        lines.append(
            _t(
                lang,
                "lim.scope",
                n=scope.get("targets_in_report", 0),
                m=scope.get("targets_in_project", 0),
            )
        )
    rows = dataset.get("totality") or []
    for state, key in (("none", "lim.none_scanned"), ("incomplete", "lim.incomplete")):
        hosts = [r["hostname"] for r in rows if r["state"] == state]
        if hosts:
            shown = ", ".join(hosts[:8]) + (f" +{len(hosts) - 8}" if len(hosts) > 8 else "")
            lines.append(_t(lang, key, n=len(hosts), hosts=shown))
    coverage = dataset.get("coverage") or {}
    if coverage.get("places_not_tested"):
        lines.append(
            _t(
                lang,
                "lim.places",
                known=coverage.get("places_known", 0),
                n=coverage["places_not_tested"],
            )
        )
    summaries = [m["summary"] for m in dataset.get("methodology") or []]
    not_tested = sum(s.get("not_tested", 0) for s in summaries)
    incomplete = sum(s.get("incomplete", 0) for s in summaries)
    person = sum(s.get("person", 0) for s in summaries)
    if not_tested or incomplete or person:
        lines.append(
            _t(lang, "lim.cases", not_tested=not_tested, incomplete=incomplete, person=person)
        )
    if coverage.get("design_not_tested") or coverage.get("design_for_person"):
        lines.append(
            _t(
                lang,
                "lim.design",
                n=coverage.get("design_not_tested", 0),
                person=coverage.get("design_for_person", 0),
            )
        )
    stats = dataset.get("stats") or {}
    if stats.get("leads"):
        lines.append(_t(lang, "lim.leads", n=stats["leads"]))
    if stats.get("not_observed"):
        lines.append(_t(lang, "lim.not_observed", n=stats["not_observed"]))
    return lines or [_t(lang, "lim.nothing")]


def timeline_when(iso: str | None) -> str:
    """A moment as the timeline writes it: the day and the minute, in UTC."""
    if not iso:
        return "—"
    try:
        from datetime import UTC

        return datetime.fromisoformat(iso).astimezone(UTC).strftime("%d %b %Y %H:%M")
    except ValueError:
        return iso


def timeline_what(lang: str, entry: dict) -> str:
    """One event of the timeline as a line, with its target where it has one."""
    fill = dict(entry.get("fill") or {})
    if "method" in fill:
        fill["method"] = _t(lang, f"tl.method.{fill['method']}")
    if "profile" in fill:
        fill["profile"] = _t(lang, f"profile.{fill['profile']}") if fill["profile"] else "—"
    if "requests" in fill:
        fill["requests"] = f"{int(fill['requests']):,}"
    line = _t(lang, entry["key"], **fill)
    return f"{line} — {entry['target']}" if entry.get("target") else line


# ── Standards and versions (app/mappings.py) ─────────────────────────────────


def standards_rows(dataset: dict, lang: str) -> list[dict[str, str]]:
    """A report's manifest as its table prints it, one row a standard and
    version: the name with what it was used for, the version, how many
    findings are mapped to it, and where it was read."""
    from app.reporting.i18n import t

    rows = []
    for entry in dataset.get("standards") or []:
        about = []
        if entry.get("counted_by"):
            about.append(t(lang, "std.counted_by"))
        if entry.get("held_to"):
            about.append(t(lang, "std.held_to"))
        note = f"std.note.{entry.get('standard')}"
        if entry.get("standard") == "epss" and entry.get("version"):
            note += ".versioned"
        if note in STRINGS:
            about.append(t(lang, note))
        for counted in ("not_in_list", "not_for_classifying"):
            if entry.get("standard") == "cwe" and entry.get(counted):
                about.append(t(lang, f"std.cwe.{counted}", n=entry[counted]))
        count = str(entry["findings"]) if "findings" in entry else "—"
        if entry.get("computed"):
            count += f" ({t(lang, 'std.computed', n=entry['computed'])})"
        source = [str(entry.get("source") or "")]
        if entry.get("retrieved"):
            source.append(t(lang, "std.retrieved", date=entry["retrieved"]))
        if entry.get("as_of"):
            source.append(t(lang, "std.as_of", date=entry["as_of"]))
        rows.append(
            {
                "title": str(entry.get("title") or entry.get("standard") or ""),
                "about": " ".join(about),
                "version": str(entry.get("version") or "") or "—",
                "findings": count,
                "source": " · ".join(part for part in source if part) or "—",
                "digest": t(lang, "std.digest", digest=entry["sha256"])
                if entry.get("sha256")
                else "",
            }
        )
    return rows
