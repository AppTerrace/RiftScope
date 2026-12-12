"""The words of a report's cryptographic inventory, in English and Bahasa
Indonesia, and the rows both formats print.

app/crypto_inventory.py makes the inventory and says, for each algorithm a
target was seen to use, what NIST IR 8547 says of it. This module turns that
into what a reader sees; both renderers (html.py, docx_report.py) ask here,
so a PDF and a Word report say the same thing.

The publication's own sentences (what "deprecated" and "disallowed" mean,
and the rule every row of its Tables 2 and 4 follows) are quoted as it wrote
them, in English, in both languages: a citation is not translated. The names
of families and the reasons a family has no row come from the table of names
(app/standards/riftscope_crypto_names.json), which has both languages.

The section is information for migration planning. Nothing here rates,
counts toward a finding or changes a figure of the report.
"""

from __future__ import annotations

from typing import Any

from app import crypto_inventory as ci

STRINGS: dict[str, dict[str, str]] = {
    "sec.crypto": {"en": "Cryptographic inventory", "id": "Inventaris kriptografi"},
    "n.crypto_entry.one": {"en": "{n} entry", "id": "{n} entri"},
    "n.crypto_entry.many": {"en": "{n} entries", "id": "{n} entri"},
    "crypto.text": {
        "en": "This is an inventory for planning the migration to post-quantum cryptography, "
        "not a vulnerability rating. It lists the public-key algorithms that the scans and "
        "app analyses of these targets saw in use, and what {standard} says of each. Nothing "
        "in it is a finding, and nothing in it is counted in the risk rating or in any figure "
        "of this report.",
        "id": "Ini adalah inventaris untuk perencanaan migrasi ke kriptografi pascakuantum, "
        "bukan penilaian kerentanan. Inventaris ini memuat algoritma kunci publik yang "
        "terlihat digunakan oleh pemindaian dan analisis aplikasi atas target-target ini, "
        "beserta apa yang dinyatakan {standard} tentang masing-masing. Tidak ada isinya yang "
        "merupakan temuan, dan tidak ada isinya yang dihitung dalam peringkat risiko atau "
        "dalam angka mana pun dari laporan ini.",
    },
    "crypto.rule": {
        "en": "The publication lists the quantum-vulnerable digital signature algorithms (its "
        "Table 2) and key-establishment schemes (Table 4), each with the same transition, and "
        "says (section {section}): “{says}”",
        "id": "Publikasi tersebut memuat algoritma tanda tangan digital (Tabel 2-nya) dan "
        "skema pembentukan kunci (Tabel 4) yang rentan terhadap komputer kuantum, "
        "masing-masing dengan transisi yang sama, dan menyatakan (bagian {section}): “{says}”",
    },
    "crypto.terms": {
        "en": "Its two terms (section {section}): “{deprecated}” “{disallowed}”",
        "id": "Kedua istilahnya (bagian {section}): “{deprecated}” “{disallowed}”",
    },
    "crypto.earlier": {
        "en": "On key establishment it adds (section {section}): “{says}”",
        "id": "Tentang pembentukan kunci, publikasi itu menambahkan (bagian {section}): “{says}”",
    },
    "crypto.quoted": {
        "en": "The publication's sentences are quoted as it wrote them.",
        "id": "Kalimat-kalimat publikasi tersebut dikutip dalam bahasa aslinya, sebagaimana "
        "tertulis.",
    },
    "crypto.no_standard": {
        "en": "The publication's tables are not installed in this release: the algorithms "
        "below are listed and not judged.",
        "id": "Tabel publikasi tersebut tidak terpasang dalam rilis ini: algoritma di bawah "
        "ini dicantumkan tanpa dinilai.",
    },
    "crypto.counts": {"en": "Listed: {counts}.", "id": "Tercantum: {counts}."},
    "crypto.count.quantum_vulnerable": {
        "en": "{n} quantum-vulnerable",
        "id": "{n} rentan kuantum",
    },
    "crypto.count.below_table": {
        "en": "{n} weaker than its table covers",
        "id": "{n} lebih lemah dari cakupan tabelnya",
    },
    "crypto.count.post_quantum": {"en": "{n} post-quantum", "id": "{n} pascakuantum"},
    "crypto.count.hybrid": {"en": "{n} hybrid", "id": "{n} hibrida"},
    "crypto.count.combined_unlisted": {
        "en": "{n} combined without a post-quantum part",
        "id": "{n} gabungan tanpa bagian pascakuantum",
    },
    "crypto.count.not_listed": {"en": "{n} not in the tables", "id": "{n} tidak ada dalam tabel"},
    "crypto.count.not_recognised": {"en": "{n} not recognised", "id": "{n} tidak dikenali"},
    # The table of one target.
    "crypto.col.use": {"en": "Use", "id": "Penggunaan"},
    "crypto.col.algorithm": {"en": "Algorithm", "id": "Algoritma"},
    "crypto.col.where": {"en": "Where it was seen", "id": "Tempat terlihat"},
    "crypto.col.says": {"en": "What {short} says", "id": "Menurut {short}"},
    "crypto.usage.tls_key_exchange": {"en": "TLS key exchange", "id": "Pertukaran kunci TLS"},
    "crypto.usage.certificate_key": {"en": "Certificate key", "id": "Kunci sertifikat"},
    "crypto.usage.certificate_signature": {
        "en": "Certificate signature",
        "id": "Tanda tangan sertifikat",
    },
    "crypto.usage.token_signature": {"en": "Token signature", "id": "Tanda tangan token"},
    "crypto.usage.ssh_key_exchange": {"en": "SSH key exchange", "id": "Pertukaran kunci SSH"},
    "crypto.usage.ssh_host_key": {"en": "SSH host key", "id": "Kunci host SSH"},
    "crypto.usage.app_signing_key": {
        "en": "App signing key",
        "id": "Kunci penandatanganan aplikasi",
    },
    "crypto.usage.app_certificate_signature": {
        "en": "App certificate signature",
        "id": "Tanda tangan sertifikat aplikasi",
    },
    "crypto.seen.offered_post_quantum": {
        "en": "TLS 1.3: the group the server picked among the groups with ML-KEM it was offered",
        "id": "TLS 1.3: grup yang dipilih server di antara grup ber-ML-KEM yang ditawarkan "
        "kepadanya",
    },
    "crypto.seen.offered_classical": {
        "en": "TLS 1.3: the group the server picked among the classical groups it was offered",
        "id": "TLS 1.3: grup yang dipilih server di antara grup klasik yang ditawarkan kepadanya",
    },
    "crypto.seen.of_cipher_suite": {
        "en": "named by the cipher suite: {detail}",
        "id": "disebut oleh cipher suite: {detail}",
    },
    "crypto.seen.server_certificate": {"en": "the server's certificate", "id": "sertifikat server"},
    "crypto.seen.chain_certificate": {
        "en": "a certificate of the chain the server sent",
        "id": "sertifikat dalam rantai yang dikirim server",
    },
    "crypto.seen.session_token": {
        "en": "a token of the account '{detail}'",
        "id": "token milik akun '{detail}'",
    },
    "crypto.seen.server_offers": {
        "en": "offered by the SSH server",
        "id": "ditawarkan oleh server SSH",
    },
    "crypto.seen.signing_certificate": {
        "en": "the app's signing certificate",
        "id": "sertifikat penandatanganan aplikasi",
    },
    "crypto.bits": {"en": "{n} bits", "id": "{n} bit"},
    "crypto.status.quantum_vulnerable": {"en": "Quantum-vulnerable", "id": "Rentan kuantum"},
    "crypto.status.below_table": {
        "en": "Weaker than its table covers",
        "id": "Lebih lemah dari cakupan tabelnya",
    },
    "crypto.status.post_quantum": {"en": "Post-quantum", "id": "Pascakuantum"},
    "crypto.status.hybrid": {"en": "Hybrid", "id": "Hibrida"},
    "crypto.status.combined_unlisted": {
        "en": "Combined, no post-quantum part",
        "id": "Gabungan, tanpa bagian pascakuantum",
    },
    "crypto.status.not_listed": {"en": "Not in the tables", "id": "Tidak ada dalam tabel"},
    "crypto.status.not_recognised": {"en": "Not recognised", "id": "Tidak dikenali"},
    "crypto.table": {"en": "Table {n}", "id": "Tabel {n}"},
    "crypto.part.sized": {
        "en": "{name} (about {bits} bits of classical security strength)",
        "id": "{name} (sekitar {bits} bit kekuatan keamanan klasik)",
    },
    "crypto.part.quantum_vulnerable": {
        "en": "{name}: {table}, deprecated after {deprecated}, disallowed after {disallowed}",
        "id": "{name}: {table}, usang setelah {deprecated}, tidak diizinkan setelah {disallowed}",
    },
    "crypto.part.below_table": {
        "en": "{name}: weaker than {table} covers, whose row begins at {minimum} bits of "
        "classical security strength",
        "id": "{name}: lebih lemah dari cakupan {table}, yang barisnya dimulai pada {minimum} "
        "bit kekuatan keamanan klasik",
    },
    "crypto.part.post_quantum": {
        "en": "{name}: {table}, post-quantum",
        "id": "{name}: {table}, pascakuantum",
    },
    "crypto.combines": {"en": "Combines {parts}", "id": "Menggabungkan {parts}"},
    "crypto.not_recognised_text": {
        "en": "This product's table of names does not hold this name: it is not judged.",
        "id": "Tabel nama produk ini tidak memuat nama ini: nama ini tidak dinilai.",
    },
    # What was asked and not read.
    "crypto.not_read": {"en": "Asked and not read", "id": "Ditanyakan dan tidak terbaca"},
    "crypto.not_read.col.where": {"en": "Where", "id": "Tempat"},
    "crypto.not_read.col.what": {"en": "What was not read", "id": "Yang tidak terbaca"},
    "crypto.not_read.no_post_quantum_group": {
        "en": "The server refused every group with ML-KEM it was offered ({detail}).",
        "id": "Server menolak setiap grup ber-ML-KEM yang ditawarkan kepadanya ({detail}).",
    },
    "crypto.not_read.no_classical_group": {
        "en": "The server refused every classical group it was offered ({detail}).",
        "id": "Server menolak setiap grup klasik yang ditawarkan kepadanya ({detail}).",
    },
    "crypto.not_read.group_not_asked": {
        "en": "Which key-exchange group the server picks could not be asked.",
        "id": "Grup pertukaran kunci yang dipilih server tidak dapat ditanyakan.",
    },
    "crypto.not_read.group_not_read_tls12": {
        "en": "The server speaks TLS 1.2 at most, whose cipher suite names a kind of key "
        "exchange and no group: the group was not read ({detail}).",
        "id": "Server paling tinggi menggunakan TLS 1.2, yang cipher suite-nya menyebut jenis "
        "pertukaran kunci tanpa grup: grupnya tidak terbaca ({detail}).",
    },
    "crypto.not_read.key_exchange_not_read": {
        "en": "The cipher suite's kind of key exchange is not in this product's table ({detail}).",
        "id": "Jenis pertukaran kunci cipher suite ini tidak ada dalam tabel produk ini "
        "({detail}).",
    },
    "crypto.not_read.certificate_part_not_read": {
        "en": "A part of a certificate could not be read.",
        "id": "Sebagian sertifikat tidak dapat dibaca.",
    },
    "crypto.not_read.chain_not_sent": {
        "en": "The server sent its own certificate without the chain above it: the "
        "certificates above it were not read.",
        "id": "Server mengirim sertifikatnya sendiri tanpa rantai di atasnya: sertifikat di "
        "atasnya tidak terbaca.",
    },
    "crypto.not_read.ssh_not_read": {
        "en": "The SSH service did not send its algorithm lists.",
        "id": "Layanan SSH tidak mengirimkan daftar algoritmanya.",
    },
    "crypto.not_read.ssh_waits": {
        "en": "The SSH server lists its algorithms only after the client's identification "
        "line, which this scan did not send: a port scan sends nothing unless the "
        "installation is set to send that line.",
        "id": "Server SSH baru mencantumkan algoritmanya setelah baris identifikasi klien, "
        "yang tidak dikirim oleh pemindaian ini: pemindaian port tidak mengirim apa pun "
        "kecuali instalasi diatur untuk mengirim baris tersebut.",
    },
    # Where the target's inventory was read.
    "crypto.read_by": {"en": "Read by {sources}.", "id": "Dibaca oleh {sources}."},
    "crypto.check.tls_certificate": {
        "en": "the TLS check of the scan of {date}",
        "id": "pemeriksaan TLS pada pemindaian {date}",
    },
    "crypto.check.network_services": {
        "en": "the network services check of the scan of {date}",
        "id": "pemeriksaan layanan jaringan pada pemindaian {date}",
    },
    "crypto.check.session_management": {
        "en": "the session check of the scan of {date}",
        "id": "pemeriksaan sesi pada pemindaian {date}",
    },
    "crypto.check.apk_signing": {
        "en": "the app analysis of {date}",
        "id": "analisis aplikasi tanggal {date}",
    },
    "crypto.check.other": {
        "en": "the check {check} of the scan of {date}",
        "id": "pemeriksaan {check} pada pemindaian {date}",
    },
    "crypto.not_looked_at": {
        "en": "What this inventory does not cover: TLS on ports other than the target's own "
        "address, and on more than one of its IP addresses; algorithms a target uses where "
        "the scans cannot see them — between its own services, in its storage, in code that "
        "was not analysed; symmetric ciphers and hash functions, which {short} treats apart "
        "from these tables (section 4.1.3), since only public-key algorithms are listed here; "
        "the size of the key behind an SSH host-key name or a token's alg, which the name "
        "does not give; client certificates; and other protocols than TLS and SSH, such as "
        "IPsec or signed email. A TLS server is asked which group it picks among the groups "
        "the scanner offers, so a group it would pick only among others is not seen. A check "
        "that did not run says nothing: an algorithm that is not listed here was not shown to "
        "be absent.",
        "id": "Hal yang tidak dicakup inventaris ini: TLS pada port selain alamat target itu "
        "sendiri, dan pada lebih dari satu alamat IP-nya; algoritma yang digunakan target di "
        "tempat yang tidak terlihat oleh pemindaian — antara layanan-layanannya sendiri, "
        "dalam penyimpanannya, dalam kode yang tidak dianalisis; cipher simetris dan fungsi "
        "hash, yang dibahas {short} terpisah dari tabel-tabel ini (bagian 4.1.3), karena di "
        "sini hanya algoritma kunci publik yang dicantumkan; ukuran kunci di balik nama kunci "
        "host SSH atau alg sebuah token, yang tidak disebut oleh namanya; sertifikat klien; "
        "dan protokol selain TLS dan SSH, seperti IPsec atau email bertanda tangan. Server "
        "TLS ditanya grup mana yang dipilihnya di "
        "antara grup yang ditawarkan pemindai, sehingga grup yang hanya akan dipilihnya di "
        "antara grup lain tidak terlihat. Pemeriksaan yang tidak dijalankan tidak menyatakan "
        "apa pun: algoritma yang tidak tercantum di sini tidak terbukti tidak digunakan.",
    },
}

# How an entry was seen, where its detail is shown on a line of its own: a
# certificate's subject, an SSH server's software. The others put it in their
# sentence (a cipher suite, an account) or have none worth a line ("TLS 1.3").
_DETAIL_APART = frozenset(
    {ci.SERVER_CERTIFICATE, ci.CHAIN_CERTIFICATE, ci.SERVER_OFFERS, ci.SIGNING_CERTIFICATE}
)
# Notes whose detail is something read (the groups offered, a cipher suite)
# and is printed in their sentence. Any other note's detail is the run's own
# account of an error, which stays with the scan and is not printed.
_NOTE_DETAIL = frozenset(
    {
        ci.NO_POST_QUANTUM_GROUP,
        ci.NO_CLASSICAL_GROUP,
        ci.GROUP_NOT_READ_TLS12,
        ci.KEY_EXCHANGE_NOT_READ,
    }
)


def _t(lang: str, key: str, **fmt: object) -> str:
    from app.reporting.i18n import t

    return t(lang, key, **fmt)


def _table_name(lang: str, table: str) -> str:
    """ "Table 2" as the report's language writes it."""
    number = table.removeprefix("Table").strip()
    return _t(lang, "crypto.table", n=number) if number else table


def _part(lang: str, part: dict[str, Any]) -> str:
    """What the tables say of one family an algorithm is made of."""
    name = str(part.get("name_id" if lang == "id" else "name") or part.get("family") or "")
    if part.get("parameter_set"):
        name = f"{name} ({part['parameter_set']})"
    status = part.get("status")
    if status == ci.NOT_LISTED:
        why = str(part.get("why_id" if lang == "id" else "why") or part.get("why") or "")
        return f"{name}: {why}" if why else name
    table = _table_name(lang, str(part.get("table") or ""))
    if status == ci.BELOW_TABLE:
        return _t(
            lang,
            "crypto.part.below_table",
            name=name,
            table=table,
            minimum=part.get("minimum") or "",
        )
    if status == ci.POST_QUANTUM:
        return _t(lang, "crypto.part.post_quantum", name=name, table=table)
    if isinstance(part.get("strength"), int) and part["strength"] > 0:
        name = _t(lang, "crypto.part.sized", name=name, bits=part["strength"])
    return _t(
        lang,
        "crypto.part.quantum_vulnerable",
        name=name,
        table=table,
        deprecated=part.get("deprecated_after") or "",
        disallowed=part.get("disallowed_after") or "",
    )


def _says(lang: str, entry: dict[str, Any]) -> str:
    """What the tables say of one entry, in a sentence."""
    if entry["status"] == ci.NOT_RECOGNISED:
        return _t(lang, "crypto.not_recognised_text")
    parts = [_part(lang, part) for part in entry.get("parts") or []]
    if len(parts) > 1:
        # One sentence: a part's reason loses its full stop before the next.
        joined = "; ".join(part.rstrip(".") for part in parts)
        return _t(lang, "crypto.combines", parts=joined)
    return parts[0] if parts else ""


def _row(lang: str, entry: dict[str, Any]) -> dict[str, str]:
    seen, detail = str(entry.get("seen") or ""), str(entry.get("detail") or "")
    phrase = _t(lang, f"crypto.seen.{seen}", detail=detail) if seen in ci.SEEN else ""
    return {
        "use": _t(lang, f"crypto.usage.{entry['usage']}"),
        "algorithm": str(entry.get("name") or ""),
        "size": _t(lang, "crypto.bits", n=entry["bits"]) if entry.get("bits") else "",
        "where": str(entry.get("at") or ""),
        "seen": phrase,
        "detail": detail if seen in _DETAIL_APART else "",
        "status": str(entry["status"]),
        "status_text": _t(lang, f"crypto.status.{entry['status']}"),
        "says": _says(lang, entry),
    }


def _not_read(lang: str, note: dict[str, Any]) -> dict[str, str]:
    what = str(note.get("what") or "")
    detail = str(note.get("detail") or "") if what in _NOTE_DETAIL else ""
    return {
        "where": str(note.get("at") or ""),
        "what": _t(lang, f"crypto.not_read.{what}", detail=detail or "—"),
    }


def _read_by(lang: str, sources: list[dict[str, Any]]) -> str:
    said = []
    for source in sources:
        check = str(source.get("check") or "")
        key = f"crypto.check.{check}"
        date = str(source.get("at") or "")[:10] or "—"
        if key in STRINGS:
            said.append(_t(lang, key, date=date))
        else:
            said.append(_t(lang, "crypto.check.other", check=check, date=date))
    return _t(lang, "crypto.read_by", sources="; ".join(said)) if said else ""


def section(dataset: dict, lang: str) -> dict[str, Any] | None:
    """The report's cryptographic inventory as both formats print it, or
    None where no check read anything of any target (the report then has no
    such section): the sentences that open it, one table a target with the
    lines of what was asked and not read, and what the inventory does not
    cover."""
    held = dataset.get("crypto_inventory")
    if not isinstance(held, dict) or not held.get("targets"):
        return None
    std = held.get("standard") or {}
    short = str(std.get("short") or "NIST IR 8547")
    quoted = held.get("quoted") or {}
    intro = [
        _t(
            lang,
            "crypto.text",
            standard=str(std.get("title_id" if lang == "id" else "title") or short),
        )
    ]
    if not std:
        intro.append(_t(lang, "crypto.no_standard"))
    else:
        if quoted.get("all_quantum_vulnerable"):
            intro.append(
                _t(
                    lang,
                    "crypto.rule",
                    section=quoted.get("all_quantum_vulnerable_section") or "",
                    says=quoted["all_quantum_vulnerable"],
                )
            )
        if quoted.get("deprecated") and quoted.get("disallowed"):
            intro.append(
                _t(
                    lang,
                    "crypto.terms",
                    section=quoted.get("terms_section") or "",
                    deprecated=quoted["deprecated"],
                    disallowed=quoted["disallowed"],
                )
            )
        if quoted.get("earlier_for_key_establishment"):
            intro.append(
                _t(
                    lang,
                    "crypto.earlier",
                    section=quoted.get("earlier_for_key_establishment_section") or "",
                    says=quoted["earlier_for_key_establishment"],
                )
            )
        intro.append(_t(lang, "crypto.quoted"))
    counts = held.get("counts") or {}
    listed = [
        _t(lang, f"crypto.count.{status}", n=counts[status])
        for status in ci.STATUSES
        if counts.get(status)
    ]
    if listed:
        intro.append(_t(lang, "crypto.counts", counts=", ".join(listed)))
    targets = []
    for target in held["targets"]:
        targets.append(
            {
                "hostname": str(target.get("hostname") or ""),
                "rows": [_row(lang, entry) for entry in target.get("entries") or []],
                "not_read": [_not_read(lang, note) for note in target.get("not_read") or []],
                "read_by": _read_by(lang, target.get("read_by") or []),
            }
        )
    return {
        "intro": intro,
        "head": [
            _t(lang, "crypto.col.use"),
            _t(lang, "crypto.col.algorithm"),
            _t(lang, "crypto.col.where"),
            _t(lang, "crypto.col.says", short=short),
        ],
        "targets": targets,
        "total": int(held.get("total") or sum(len(t["rows"]) for t in targets)),
        "not_looked_at": _t(lang, "crypto.not_looked_at", short=short),
    }
