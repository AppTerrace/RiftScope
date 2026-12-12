"""Report localization: English and Bahasa Indonesia from one string table.

Renderers call t(lang, key, **fmt); the same template drives both languages.
"""

from __future__ import annotations

import logging
import math

from app import cvss_version

log = logging.getLogger(__name__)

_STRINGS: dict[str, dict[str, str]] = {
    # Report titles
    "title.executive": {"en": "Executive Summary", "id": "Ringkasan Eksekutif"},
    "title.technical": {
        "en": "Technical Security Assessment Report",
        "id": "Laporan Teknis Penilaian Keamanan",
    },
    "title.delta": {"en": "Change (Delta) Report", "id": "Laporan Perubahan (Delta)"},
    "title.closure": {"en": "Assessment Closure Letter", "id": "Surat Penutupan Penilaian"},
    "title.tracker": {"en": "Findings Tracker", "id": "Pelacak Temuan"},
    # Signal layout (cover, overview band, tickets, delta hero, closure strip)
    "cover.eyebrow": {"en": "Security assessment", "id": "Penilaian keamanan"},
    "common.criticality": {"en": "Project criticality", "id": "Kritikalitas proyek"},
    "common.roe_signed": {
        "en": "Rules of engagement signed {date}",
        "id": "Aturan pelibatan ditandatangani {date}",
    },
    "common.date": {"en": "Date", "id": "Tanggal"},
    "common.more": {"en": "+{n} more", "id": "+{n} lainnya"},
    "chart.by_target": {"en": "Open by target", "id": "Terbuka per target"},
    "chart.all": {"en": "All", "id": "Semua"},
    "chart.sev_all": {"en": "By severity", "id": "Per tingkat keparahan"},
    "chart.matrix_axis": {"en": "Confidence of the finding", "id": "Keyakinan temuan"},
    "chart.fewer": {"en": "Fewer", "id": "Sedikit"},
    "chart.more": {"en": "More", "id": "Banyak"},
    "key.schedule": {"en": "Fix-by schedule", "id": "Jadwal perbaikan"},
    "key.fix_within": {"en": "Fix within {due}", "id": "Perbaiki dalam {due}"},
    "cov.findings": {"en": "Findings", "id": "Temuan"},
    "cov.open": {"en": "Open by severity", "id": "Terbuka per keparahan"},
    "cov.type": {"en": "Type", "id": "Jenis"},
    "sum.in_report": {"en": "Findings in this report", "id": "Temuan dalam laporan ini"},
    "sum.open": {"en": "open", "id": "terbuka"},
    "sum.closed": {"en": "closed", "id": "ditutup"},
    "tk.confirmed": {
        "en": "Severity confirmed by reviewer",
        "id": "Keparahan dikonfirmasi peninjau",
    },
    "res.code": {"en": "Code example", "id": "Contoh kode"},
    "trace.function": {"en": "API function", "id": "Fungsi API"},
    "trace.operation": {"en": "Operation", "id": "Operasi"},
    "trace.spec": {"en": "Specification", "id": "Spesifikasi"},
    "trace.section": {"en": "Section", "id": "Bagian"},
    "delta.open_prev": {"en": "Open · previous report", "id": "Terbuka · laporan sebelumnya"},
    "delta.open_now": {"en": "Open · now", "id": "Terbuka · sekarang"},
    "delta.net_label": {
        "en": "net change in open findings",
        "id": "perubahan bersih temuan terbuka",
    },
    "delta.how": {"en": "How {base} became {now}", "id": "Bagaimana {base} menjadi {now}"},
    "delta.into": {"en": "Added to open", "id": "Masuk ke terbuka"},
    "delta.out": {"en": "Removed from open", "id": "Keluar dari terbuka"},
    "delta.total": {"en": "Open total", "id": "Total terbuka"},
    "delta.no_effect": {"en": "No effect on total", "id": "Tidak mengubah total"},
    "delta.prev": {"en": "Previous report", "id": "Laporan sebelumnya"},
    "delta.now": {"en": "Open now", "id": "Terbuka sekarang"},
    "delta.moved": {"en": "Findings that moved", "id": "Temuan yang berubah"},
    "delta.status_now": {"en": "Status now", "id": "Status sekarang"},
    "closure.found": {"en": "Findings identified", "id": "Temuan teridentifikasi"},
    "closure.remediated": {"en": "Remediated and verified", "id": "Diperbaiki dan diverifikasi"},
    "closure.accepted": {"en": "Formally risk-accepted", "id": "Risiko diterima secara formal"},
    # Common chrome
    "common.confidential": {"en": "CONFIDENTIAL", "id": "RAHASIA"},
    "common.generated": {"en": "Generated", "id": "Dibuat"},
    "common.by": {"en": "by", "id": "oleh"},
    "common.prepared_for": {"en": "Prepared for", "id": "Disiapkan untuk"},
    "common.project": {"en": "Project", "id": "Proyek"},
    "common.organization": {"en": "Organization", "id": "Organisasi"},
    "common.window": {"en": "Assessment window", "id": "Jendela penilaian"},
    "common.authorized_by": {"en": "Authorized by", "id": "Diotorisasi oleh"},
    "common.scope": {"en": "Scope", "id": "Ruang lingkup"},
    "common.targets": {"en": "Targets", "id": "Target"},
    "common.to": {"en": "to", "id": "hingga"},
    # Severity
    "sev.critical": {"en": "Critical", "id": "Kritis"},
    "sev.high": {"en": "High", "id": "Tinggi"},
    "sev.medium": {"en": "Medium", "id": "Sedang"},
    "sev.low": {"en": "Low", "id": "Rendah"},
    "sev.info": {"en": "Informational", "id": "Informasi"},
    # Status
    "st.open": {"en": "Open", "id": "Terbuka"},
    "st.confirmed": {"en": "Confirmed", "id": "Dikonfirmasi"},
    "st.assigned": {"en": "Assigned", "id": "Ditugaskan"},
    "st.in_progress": {"en": "In progress", "id": "Sedang dikerjakan"},
    "st.fix_claimed": {"en": "Fix claimed", "id": "Perbaikan diklaim"},
    "st.retest": {"en": "Retesting", "id": "Pengujian ulang"},
    "st.closed": {"en": "Closed", "id": "Ditutup"},
    "st.reopened": {"en": "Reopened", "id": "Dibuka kembali"},
    "st.risk_accepted": {"en": "Risk accepted", "id": "Risiko diterima"},
    "st.false_positive": {"en": "False positive", "id": "Positif palsu"},
    "st.remediated": {"en": "Remediated", "id": "Diperbaiki"},
    # Sections
    "sec.risk_posture": {"en": "Risk posture", "id": "Postur risiko"},
    "sec.by_severity": {"en": "Open findings by severity", "id": "Temuan terbuka per keparahan"},
    "sec.remediation": {"en": "Remediation progress", "id": "Kemajuan perbaikan"},
    "sec.key_findings": {"en": "Key findings", "id": "Temuan utama"},
    "sec.all_findings": {"en": "Findings", "id": "Temuan"},
    "sec.methodology": {"en": "Methodology", "id": "Metodologi"},
    "sec.scope_auth": {"en": "Scope & authorization", "id": "Ruang lingkup & otorisasi"},
    # Finding fields
    "fld.description": {"en": "Description", "id": "Deskripsi"},
    "fld.location": {"en": "Location", "id": "Lokasi"},
    "fld.severity": {"en": "Severity", "id": "Keparahan"},
    "fld.priority": {"en": "Priority", "id": "Prioritas"},
    "fld.status": {"en": "Status", "id": "Status"},
    "fld.confidence": {"en": "Confidence", "id": "Keyakinan"},
    "fld.cvss": {"en": "CVSS 4.0", "id": "CVSS 4.0"},
    # EPSS beside the CVE: the chance it is exploited in the next 30 days, as
    # the CVE feed in use carries it. It changes neither severity nor priority.
    "fld.epss": {"en": "EPSS", "id": "EPSS"},
    # The score a finding keeps, "as of" the day of the scores it came from.
    "epss.value": {
        "en": "{score} chance of exploitation in 30 days · percentile {percentile} · as of {date}",
        "id": "peluang dieksploitasi {score} dalam 30 hari · persentil {percentile} · per {date}",
    },
    "epss.of": {"en": "{cve}: ", "id": "{cve}: "},
    # Several CVEs, and the feed has moved on: which one scored it is not kept.
    "epss.highest": {"en": "highest of its CVEs: ", "id": "tertinggi di antara CVE-nya: "},
    "epss.model": {"en": " · EPSS model {version}", "id": " · model EPSS {version}"},
    "epss.age": {"en": " ({n} days old)", "id": " ({n} hari yang lalu)"},
    "epss.unknown": {"en": "Not known", "id": "Tidak diketahui"},
    # What the feed in use says when the report is made, where that is not
    # what the finding keeps.
    "epss.now": {
        "en": " · now {score}, percentile {percentile}",
        "id": " · kini {score}, persentil {percentile}",
    },
    "epss.now_on": {"en": " (scores of {date})", "id": " (skor per {date})"},
    "epss.exploited": {
        "en": "Known exploited (CISA catalogue{version}{added}) · ",
        "id": "Diketahui dieksploitasi (katalog CISA{version}{added}) · ",
    },
    "epss.exploited_added": {"en": ", added {date}", "id": ", ditambahkan {date}"},
    # A rating the finding's source gave in a version other than 3.x, beside
    # the product's own 4.0 rating.
    "fld.cvss_as_given": {"en": "{label} · source", "id": "{label} · sumber"},
    "fld.cwe": {"en": "CWE", "id": "CWE"},
    "fld.owasp": {"en": "OWASP", "id": "OWASP"},
    "fld.owasp_note": {
        "en": "Why the editions differ",
        "id": "Mengapa kedua edisi berbeda",
    },
    "fld.attack": {
        "en": "ATT&CK technique an adversary could use",
        "id": "Teknik ATT&CK yang dapat dipakai penyerang",
    },
    "fld.evidence": {"en": "Evidence (redacted)", "id": "Bukti (disunting)"},
    "fld.proof_request": {"en": "Request sent", "id": "Permintaan yang dikirim"},
    "fld.proof_answer": {"en": "Answer received", "id": "Jawaban yang diterima"},
    "fld.screenshot": {
        "en": "What the scan's browser showed",
        "id": "Tampilan pada peramban pemindai",
    },
    "proof.role.proof": {"en": "showed the finding", "id": "menunjukkan temuan"},
    "proof.role.compared": {"en": "compared with", "id": "pembanding"},
    "proof.role.observed": {
        "en": "the check's last request here",
        "id": "permintaan terakhir pemeriksaan di sini",
    },
    "proof.role.retest": {"en": "retest", "id": "uji ulang"},
    "proof.as": {"en": "sent as", "id": "dikirim sebagai"},
    "proof.masked": {
        "en": "Sessions and secrets are masked; long answers are cut.",
        "id": "Sesi dan rahasia disamarkan; jawaban panjang dipotong.",
    },
    # Under a kept request: the record itself (app/evidence_integrity.py).
    "proof.sent": {"en": "sent {when}", "id": "dikirim {when}"},
    "proof.digest": {
        "en": "SHA-256 of the stored record, taken when it was stored: {digest}",
        "id": "SHA-256 catatan tersimpan, diambil saat disimpan: {digest}",
    },
    "proof.digest_migrated": {
        "en": "SHA-256 of the stored record, taken at an upgrade after it was stored: {digest}",
        "id": "SHA-256 catatan tersimpan, diambil saat pemutakhiran setelah disimpan: {digest}",
    },
    "proof.changed": {
        "en": "THE STORED RECORD NO LONGER MATCHES THIS DIGEST: it was changed after it was stored",
        "id": "CATATAN TERSIMPAN TIDAK LAGI COCOK DENGAN DIGEST INI: catatan diubah setelah "
        "disimpan",
    },
    "fld.assignee": {"en": "Assignee", "id": "Penanggung jawab"},
    "fld.compliance": {"en": "Compliance", "id": "Kepatuhan"},
    "fld.trace": {"en": "Traced to spec function", "id": "Ditelusuri ke fungsi spesifikasi"},
    "fld.risk_until": {"en": "Risk accepted until", "id": "Risiko diterima hingga"},
    "fld.target": {"en": "Target", "id": "Target"},
    "fld.finding": {"en": "Finding", "id": "Temuan"},
    # Resolution
    "res.title": {"en": "Remediation guidance", "id": "Panduan perbaikan"},
    "res.short_term": {"en": "Short-term mitigation", "id": "Mitigasi jangka pendek"},
    "res.permanent": {"en": "Permanent fix", "id": "Perbaikan permanen"},
    "res.references": {"en": "References", "id": "Referensi"},
    # Stats
    "stat.total": {"en": "Total findings", "id": "Total temuan"},
    "stat.open": {"en": "Open", "id": "Terbuka"},
    "stat.resolved": {"en": "Resolved", "id": "Selesai"},
    "stat.accepted": {"en": "Risk accepted", "id": "Risiko diterima"},
    "stat.remediation": {"en": "Remediated/accepted", "id": "Diperbaiki/diterima"},
    # Executive narrative
    "exec.intro": {
        "en": "This assessment identified {open} open finding(s) across {targets} target(s). "
        "The highest open severity is {sev}. {pct}% of actionable findings have been remediated "
        "or formally risk-accepted.",
        "id": "Penilaian ini mengidentifikasi {open} temuan terbuka pada {targets} target. "
        "Tingkat keparahan terbuka tertinggi adalah {sev}. {pct}% dari temuan yang dapat "
        "ditindaklanjuti telah diperbaiki atau diterima sebagai risiko secara formal.",
    },
    "exec.clean": {
        "en": "No open findings remain for this project.",
        "id": "Tidak ada temuan terbuka yang tersisa untuk proyek ini.",
    },
    "method.text": {
        "en": "The assessment was carried out with RiftScope: authorized, non-destructive "
        "testing against ownership-verified targets within the authorized window. A person approved each scan's plan before "
        "anything was sent.",
        "id": "Penilaian dilakukan dengan RiftScope: pengujian yang terotorisasi dan tidak merusak "
        "terhadap target "
        "yang kepemilikannya terverifikasi dalam jendela yang diotorisasi. Seseorang menyetujui "
        "rencana setiap pemindaian sebelum apa pun dikirim.",
    },
    # The same, for a report whose scans carried the destructive authorization.
    "method.text_destructive": {
        "en": "The assessment was carried out with RiftScope: authorized testing against "
        "ownership-verified targets within the authorized window. Tests that change state on a target — the attack classes, and "
        "forms sent as a visitor sends them — ran only where the Rules of Engagement authorize "
        "destructive testing and a person approved the scan for it; every other scan was "
        "non-destructive. A person approved each scan's plan before anything was sent.",
        "id": "Penilaian dilakukan dengan RiftScope: pengujian yang terotorisasi terhadap target "
        "yang kepemilikannya "
        "terverifikasi dalam jendela yang diotorisasi. Pengujian yang mengubah keadaan target — "
        "kelas serangan, dan formulir yang dikirim seperti pengunjung mengirimnya — hanya "
        "dijalankan jika Rules of Engagement mengizinkan pengujian destruktif dan seseorang "
        "menyetujui pemindaian untuk itu; setiap pemindaian lain tidak merusak. Seseorang "
        "menyetujui rencana setiap pemindaian sebelum apa pun dikirim.",
    },
    # Delta
    "delta.since": {"en": "Changes since", "id": "Perubahan sejak"},
    "delta.new": {"en": "New findings", "id": "Temuan baru"},
    "delta.resolved": {"en": "Newly resolved", "id": "Baru diselesaikan"},
    "delta.reopened": {"en": "Reopened", "id": "Dibuka kembali"},
    "delta.accepted": {"en": "Newly risk-accepted", "id": "Risiko baru diterima"},
    "delta.still_open": {"en": "Still open", "id": "Masih terbuka"},
    "delta.none": {
        "en": "No material changes since the previous report.",
        "id": "Tidak ada perubahan berarti sejak laporan sebelumnya.",
    },
    "delta.baseline": {"en": "Baseline report", "id": "Laporan dasar"},
    # Closure letter
    "closure.subject": {
        "en": "Subject: Closure of the security assessment — {eng}",
        "id": "Perihal: Penutupan penilaian keamanan — {eng}",
    },
    # Who conducted the assessment is the testing firm, named where it is known
    # (reporting/firm_text.py, "closure.body1_firm"); the product is not its
    # author, so with no firm named nobody is said to have completed it.
    "closure.body1": {
        "en": "This letter confirms that the authorized security assessment of {org}, "
        "conducted under the project “{eng}” during {window}, has been completed.",
        "id": "Surat ini mengonfirmasi bahwa penilaian keamanan yang terotorisasi atas {org}, "
        "yang dilaksanakan dalam proyek “{eng}” selama {window}, telah selesai.",
    },
    # Who accepted is said after this, from the record of each acceptance
    # (firm_text.acceptance_text): "by the client" only where that was recorded.
    "closure.body2": {
        "en": "A total of {total} finding(s) were confirmed. {resolved} have been remediated and "
        "verified, and {accepted} were formally risk-accepted.",
        "id": "Sebanyak {total} temuan telah dikonfirmasi. {resolved} telah diperbaiki dan "
        "diverifikasi, dan {accepted} diterima sebagai risiko secara formal.",
    },
    "closure.open_some": {
        "en": "{open} remain open at the date of this letter and are listed in the technical report.",
        "id": "{open} masih terbuka pada tanggal surat ini dan tercantum dalam laporan teknis.",
    },
    "closure.open_none": {
        "en": "None remain open.",
        "id": "Tidak ada yang masih terbuka.",
    },
    "closure.not_observed": {
        "en": "{n} finding(s) reported earlier were not seen by the most recent scan; they have "
        "not been verified as fixed and are not counted above.",
        "id": "{n} temuan yang dilaporkan sebelumnya tidak terlihat pada pemindaian terakhir; "
        "temuan tersebut belum diverifikasi telah diperbaiki dan tidak dihitung di atas.",
    },
    "closure.no_more": {
        "en": "No further testing is authorized under this project.",
        "id": "Tidak ada pengujian lebih lanjut yang diotorisasi dalam proyek ini.",
    },
    "closure.body3": {
        "en": "All testing was conducted against ownership-verified targets within the authorized "
        "window, was non-destructive, and was scope-enforced throughout.",
        "id": "Seluruh pengujian dilakukan terhadap target yang kepemilikannya terverifikasi dalam "
        "jendela yang diotorisasi, bersifat tidak merusak, dan dibatasi ruang lingkupnya sepanjang waktu.",
    },
    "closure.regards": {"en": "Regards,", "id": "Hormat kami,"},
    "closure.prepared_by": {"en": "Prepared by", "id": "Disiapkan oleh"},
    # Tracker columns
    "col.id": {"en": "ID", "id": "ID"},
    "col.title": {"en": "Title", "id": "Judul"},
    "col.severity": {"en": "Severity", "id": "Keparahan"},
    "col.priority": {"en": "Priority", "id": "Prioritas"},
    "col.status": {"en": "Status", "id": "Status"},
    "col.cvss": {"en": "CVSS 4.0", "id": "CVSS 4.0"},
    # The tracker's last columns: the 4.0 vector, and the rating a finding
    # carries beside it (a tester's 3.1, or what its source gave) with the
    # CVSS version that rating is in.
    "col.cvss4_vector": {"en": "CVSS 4.0 vector", "id": "Vektor CVSS 4.0"},
    "col.cvss3_version": {"en": "Other CVSS: version", "id": "CVSS lain: versi"},
    "col.cvss3_score": {"en": "Other CVSS: score", "id": "CVSS lain: skor"},
    "col.cvss3_vector": {"en": "Other CVSS: vector", "id": "CVSS lain: vektor"},
    "col.cwe": {"en": "CWE", "id": "CWE"},
    "col.cve": {"en": "CVE", "id": "CVE"},
    "col.owasp": {"en": "OWASP", "id": "OWASP"},
    "col.target": {"en": "Target", "id": "Target"},
    "col.endpoint": {"en": "Endpoint", "id": "Endpoint"},
    "col.assignee": {"en": "Assignee", "id": "Penanggung jawab"},
    "col.confidence": {"en": "Confidence", "id": "Keyakinan"},
    "col.compliance": {"en": "Compliance", "id": "Kepatuhan"},
    # ── Report redesign ──────────────────────────────────────────────────────
    # The firm's name goes before it where one is set (firm_text.footer).
    "common.footer": {
        "en": "Confidential — prepared for the named recipient only",
        "id": "Rahasia — hanya untuk penerima yang disebutkan",
    },
    "common.distribution": {
        "en": "This report contains security-sensitive information about the systems in scope. "
        "Share it only with people responsible for their remediation.",
        "id": "Laporan ini memuat informasi keamanan yang sensitif tentang sistem dalam ruang "
        "lingkup. Bagikan hanya kepada pihak yang bertanggung jawab atas perbaikannya.",
    },
    "common.last_scan": {"en": "Latest scan", "id": "Pemindaian terakhir"},
    "common.no_scan": {"en": "No completed scan", "id": "Belum ada pemindaian selesai"},
    "n.finding.one": {"en": "{n} finding", "id": "{n} temuan"},
    "n.finding.many": {"en": "{n} findings", "id": "{n} temuan"},
    "n.target.one": {"en": "{n} target", "id": "{n} target"},
    "n.target.many": {"en": "{n} targets", "id": "{n} target"},
    "n.open.one": {"en": "{n} open", "id": "{n} terbuka"},
    "n.open.many": {"en": "{n} open", "id": "{n} terbuka"},
    "n.time.one": {"en": "seen {n} time", "id": "terlihat {n} kali"},
    "n.time.many": {"en": "seen {n} times", "id": "terlihat {n} kali"},
    "seen.feed.short": {"en": "CVE feed, not observed", "id": "feed CVE, belum diamati"},
    "seen.feed": {
        "en": "from the CVE feed, matched against a version on record; not re-observed",
        "id": "dari feed CVE, dicocokkan dengan versi yang tercatat; belum diamati ulang",
    },
    # Overall rating
    "rating.overall": {"en": "Overall risk", "id": "Risiko keseluruhan"},
    "rating.minimal": {"en": "Minimal", "id": "Minimal"},
    "rating.minimal.desc": {
        "en": "Only informational observations remain open",
        "id": "Hanya observasi informasional yang masih terbuka",
    },
    "rating.low.desc": {
        "en": "Hardening gaps; no direct exploitation path found",
        "id": "Celah penguatan; tidak ditemukan jalur eksploitasi langsung",
    },
    "rating.medium.desc": {
        "en": "Weaknesses that need fixing within a quarter",
        "id": "Kelemahan yang perlu diperbaiki dalam satu kuartal",
    },
    "rating.high.desc": {
        "en": "Exploitable issues — fix within 30 days",
        "id": "Masalah yang dapat dieksploitasi — perbaiki dalam 30 hari",
    },
    "rating.critical.desc": {
        "en": "Severe exposure — act immediately",
        "id": "Paparan berat — segera tindak lanjuti",
    },
    # Sections
    "sec.overview": {"en": "Risk overview", "id": "Ikhtisar risiko"},
    "sec.coverage": {"en": "Scope, method & coverage", "id": "Ruang lingkup, metode & cakupan"},
    "sec.index": {"en": "Findings summary", "id": "Ringkasan temuan"},
    "sec.details": {"en": "Detailed findings & remediation", "id": "Rincian temuan & perbaikan"},
    "sec.not_observed": {
        "en": "Not reported by the latest scan",
        "id": "Tidak dilaporkan oleh pemindaian terakhir",
    },
    "sec.leads": {
        "en": "Leads — reported, not confirmed",
        "id": "Petunjuk — dilaporkan, belum dikonfirmasi",
    },
    "leads.text": {
        "en": "An engine reported each of these without being sure of it, and no person has "
        "looked at it yet. They are not findings: they are not counted in the figures, the risk "
        "rating or the compliance tables of this report. A tester confirms a lead, which makes "
        "it a finding, or marks it a false positive.",
        "id": "Masing-masing dilaporkan oleh mesin pemindai tanpa keyakinan penuh, dan belum "
        "diperiksa oleh seorang pun. Ini bukan temuan: tidak dihitung dalam angka, peringkat "
        "risiko, maupun tabel kepatuhan laporan ini. Penguji mengonfirmasi sebuah petunjuk, "
        "sehingga menjadi temuan, atau menandainya sebagai positif palsu.",
    },
    "exec.leads": {
        "en": "{n} further observation(s) are leads: reported by a scan engine that was not "
        "sure, and not yet confirmed by a person. They are not counted in this report.",
        "id": "{n} pengamatan lain masih berupa petunjuk: dilaporkan oleh mesin pemindai tanpa "
        "keyakinan penuh, dan belum dikonfirmasi oleh seseorang. Petunjuk tersebut tidak "
        "dihitung dalam laporan ini.",
    },
    "exec.leads_high": {
        "en": "{n} of them are rated High or Critical, and the technical report describes each "
        "as unconfirmed.",
        "id": "{n} di antaranya berperingkat Tinggi atau Kritis, dan laporan teknis menguraikan "
        "masing-masing sebagai belum dikonfirmasi.",
    },
    "leads.high_text": {
        "en": "The leads rated High or Critical are described below as a finding is. Each is "
        "unconfirmed: until a person confirms it, it is not a finding of this report.",
        "id": "Petunjuk berperingkat Tinggi atau Kritis diuraikan di bawah seperti sebuah temuan. "
        "Masing-masing belum dikonfirmasi: sampai seseorang mengonfirmasinya, petunjuk itu bukan "
        "temuan laporan ini.",
    },
    "tag.unconfirmed": {"en": "Unconfirmed", "id": "Belum dikonfirmasi"},
    # Evidence and sign-off of a finding (app/signoff.py).
    "tag.awaiting.sign_off": {"en": "Not signed off", "id": "Belum disahkan"},
    "tag.awaiting.evidence": {"en": "No evidence on record", "id": "Tanpa bukti tercatat"},
    "fld.signed_off": {"en": "Signed off", "id": "Disahkan"},
    "fld.evidence_state": {"en": "Evidence", "id": "Bukti"},
    "evidence.recorded": {"en": "Proof on record", "id": "Bukti tersimpan"},
    "evidence.described": {"en": "Described in text", "id": "Diuraikan dalam teks"},
    "evidence.none": {"en": "None on record", "id": "Tidak ada yang tercatat"},
    "signed.none": {"en": "Not signed off", "id": "Belum disahkan"},
    "signed.migration": {
        "en": " (confirmed before sign-offs were recorded; read from the audit log)",
        "id": " (dikonfirmasi sebelum pengesahan dicatat; dibaca dari log audit)",
    },
    "exec.held": {
        "en": "{n} finding(s) in this draft were not signed off by a person, or have no "
        "evidence on record. Each is marked. The report is not released while one remains.",
        "id": "{n} temuan dalam draf ini belum disahkan oleh seseorang, atau tidak memiliki "
        "bukti tercatat. Masing-masing diberi tanda. Laporan tidak dirilis selama masih ada "
        "yang demikian.",
    },
    "sec.attack_paths": {"en": "Attack paths", "id": "Jalur serangan"},
    "paths.text": {
        "en": "Each of these findings was reached from what an earlier test of the same scan had "
        "learned about the target: one weakness led to the next.",
        "id": "Setiap temuan ini dicapai dari apa yang telah diketahui pengujian sebelumnya dalam "
        "pemindaian yang sama tentang target: satu kelemahan mengarah ke kelemahan berikutnya.",
    },
    "paths.learned": {"en": "Learned first", "id": "Diketahui lebih dulu"},
    "paths.then": {"en": "Then shown there", "id": "Lalu terbukti di sana"},
    "n.path.one": {"en": "{n} path", "id": "{n} jalur"},
    "n.path.many": {"en": "{n} paths", "id": "{n} jalur"},
    # The places no test got through at, from the scans' ledgers
    # (app/scanning/ledger.py): what the method's count of them stands for.
    "sec.untested": {"en": "Places not tested", "id": "Tempat yang tidak diuji"},
    "n.place.one": {"en": "{n} place", "id": "{n} tempat"},
    "n.place.many": {"en": "{n} places", "id": "{n} tempat"},
    "untested.text": {
        "en": "The places of the targets a value can be put in that no test got through at, "
        "the scans of each target read together. Nothing is said of them in this report. Each "
        "reason is the scan engine's own, as its coverage ledger recorded it.",
        "id": "Tempat-tempat pada target yang dapat diisi sebuah nilai dan tidak berhasil "
        "diuji, dengan semua pemindaian tiap target dibaca bersama. Laporan ini tidak "
        "menyatakan apa pun tentang tempat-tempat itu. Setiap alasan berasal dari mesin "
        "pemindai, sebagaimana tercatat dalam buku cakupannya.",
    },
    "untested.col.reason": {"en": "Reason", "id": "Alasan"},
    "untested.col.places": {"en": "Places", "id": "Tempat"},
    "untested.col.where": {"en": "Address", "id": "Alamat"},
    "untested.col.place": {"en": "Place", "id": "Tempat"},
    "untested.col.state": {"en": "Left as", "id": "Keadaan"},
    "untested.state.cut_short": {"en": "Cut short", "id": "Terhenti"},
    "untested.state.not_sent": {"en": "Not sent", "id": "Tidak dikirim"},
    "untested.state.none": {"en": "No test fits", "id": "Tidak ada uji yang cocok"},
    "untested.more": {
        "en": "Not listed here: {n} more. Each is in the map of its target and in the coverage "
        "ledger of its scan.",
        "id": "Tidak dicantumkan di sini: {n} lainnya. Masing-masing ada pada peta targetnya dan "
        "dalam buku cakupan pemindaiannya.",
    },
    "fld.led_by": {"en": "What led to it", "id": "Yang mengarah ke temuan ini"},
    "fld.steps": {"en": "To see it again", "id": "Untuk melihatnya lagi"},
    # What a person added to a finding (app/routers/finding_work.py).
    "fld.steps_person": {"en": "Steps to reproduce", "id": "Langkah reproduksi"},
    "fld.impact": {"en": "Impact", "id": "Dampak"},
    "fld.references": {"en": "References", "id": "Referensi"},
    "fld.test_case": {"en": "Testing-guide case", "id": "Kasus panduan pengujian"},
    "fld.engine_title": {"en": "Title given by the engine", "id": "Judul dari mesin pemindai"},
    "fld.figures": {"en": "Evidence figures", "id": "Gambar bukti"},
    "fld.files": {"en": "Attached files", "id": "Berkas terlampir"},
    "att.figure": {"en": "Figure {n}", "id": "Gambar {n}"},
    "fld.also_reported": {"en": "Also reported by", "id": "Juga dilaporkan oleh"},
    "fld.imported": {"en": "imported", "id": "diimpor"},
    "fld.cvss3_person": {"en": "rated by the tester", "id": "dinilai oleh penguji"},
    "tool.burp": {"en": "Burp Suite", "id": "Burp Suite"},
    "tool.zap": {"en": "ZAP", "id": "ZAP"},
    "tool.nuclei": {"en": "Nuclei", "id": "Nuclei"},
    "tool.nessus": {"en": "Nessus", "id": "Nessus"},
    "src.tester": {"en": "Written by the tester", "id": "Ditulis oleh penguji"},
    "mit.tester.title": {"en": "Recommendation by the tester", "id": "Rekomendasi penguji"},
    "steps.note": {
        "en": "each command sends the same request; a masked session stays masked — put your own "
        "in its place",
        "id": "setiap perintah mengirim permintaan yang sama; sesi yang disamarkan tetap "
        "disamarkan — ganti dengan sesi Anda sendiri",
    },
    "closure.leads": {
        "en": "{n} lead(s) — reported by a scan engine that was not sure — were not reviewed "
        "and are not counted above.",
        "id": "{n} petunjuk — dilaporkan oleh mesin pemindai tanpa keyakinan penuh — belum "
        "ditinjau dan tidak dihitung di atas.",
    },
    "delta.now_leads": {
        "en": "{n} finding(s) open in the previous report are now listed as leads, not "
        "confirmed: {titles}",
        "id": "{n} temuan yang terbuka pada laporan sebelumnya kini tercatat sebagai petunjuk, "
        "belum dikonfirmasi: {titles}",
    },
    "n.lead.one": {"en": "{n} lead", "id": "{n} petunjuk"},
    "n.lead.many": {"en": "{n} leads", "id": "{n} petunjuk"},
    "sec.definitions": {"en": "Rating definitions", "id": "Definisi penilaian"},
    "sec.compliance": {"en": "Compliance mapping", "id": "Pemetaan kepatuhan"},
    # The coverage matrix (app/methodology.py).
    "sec.test_coverage": {"en": "Test coverage", "id": "Cakupan pengujian"},
    "n.case.one": {"en": "{n} test case", "id": "{n} kasus uji"},
    "n.case.many": {"en": "{n} test cases", "id": "{n} kasus uji"},
    "mth.text": {
        "en": (
            "The test cases of the {wstg} (and, for an API, the {api}) and where each target "
            "stands on them. A case is tested when "
            "a check that covers it ran to the end and found nothing, partly tested when the "
            "checks that ran cover only part of it, and a person's where no scan tests it. "
            "A case that is not listed as tested was not tested: silence here is not a pass."
        ),
        "id": (
            "Kasus uji dari {wstg} (dan, untuk API, {api}) beserta posisi setiap target "
            "terhadapnya. Suatu kasus dinyatakan diuji bila "
            "pemeriksaan yang mencakupnya berjalan sampai selesai dan tidak menemukan apa pun, "
            "diuji sebagian bila pemeriksaan yang berjalan hanya mencakup sebagian, dan menjadi "
            "tugas orang bila tidak ada pemindaian yang mengujinya. Kasus yang tidak tercantum "
            "sebagai diuji berarti tidak diuji: tidak disebut di sini bukan berarti lulus."
        ),
    },
    "mth.id": {"en": "ID", "id": "ID"},
    "mth.case": {"en": "Test case", "id": "Kasus uji"},
    "mth.status": {"en": "Status", "id": "Status"},
    "mth.basis": {"en": "Basis", "id": "Dasar"},
    "mth.tested_by": {"en": "Scan: {checks}", "id": "Pemindaian: {checks}"},
    "mth.by_hand": {"en": "By hand: {who}", "id": "Manual: {who}"},
    "mth.findings": {"en": "Findings: {refs}", "id": "Temuan: {refs}"},
    "mth.left": {"en": "For a person: {text}", "id": "Untuk orang: {text}"},
    # A pentest's rounds (app/pentests.py), in the coverage appendix.
    "mth.round": {
        "en": "Round {n} — {date}: {families}. Approved by {who}.",
        "id": "Putaran {n} — {date}: {families}. Disetujui oleh {who}.",
    },
    "mth.round_destructive": {
        "en": " State-changing requests were authorized for it.",
        "id": " Permintaan yang mengubah keadaan diotorisasi untuk putaran ini.",
    },
    # What follows the opening is said only where it happened, from what the
    # runs and the findings record of themselves (reporting/dataset.py): a
    # report states nothing of its method that its own data does not show.
    "method.scope": {
        "en": " Every request of the built-in checks was held to the project's scope before it "
        "was sent.",
        "id": " Setiap permintaan dari pemeriksaan bawaan dibatasi pada ruang lingkup proyek "
        "sebelum dikirim.",
    },
    "method.scope_engines": {
        "en": " The external engines ({engines}) sent theirs through a proxy that applies the "
        "same scope.",
        "id": " Mesin eksternal ({engines}) mengirim permintaannya melalui proksi yang "
        "menerapkan ruang lingkup yang sama.",
    },
    # What the latest run of each target sent, by impact class
    # (app/scanning/impact.py): {parts} is "reads 212, signing in 4, …".
    "method.impact": {
        "en": " By what a request can do to a target, the latest scan of each target sent: "
        "{parts}.",
        "id": " Menurut apa yang dapat dilakukan suatu permintaan terhadap target, pemindaian "
        "terakhir tiap target mengirim: {parts}.",
    },
    "impact.reads": {
        "en": "{n} that read as a visitor's browser does",
        "id": "{n} yang membaca seperti peramban pengunjung",
    },
    "impact.signs_in": {
        "en": "{n} that signed the test accounts in or out",
        "id": "{n} untuk masuk atau keluar sebagai akun uji",
    },
    "impact.probes": {
        "en": "{n} that read with input made to provoke",
        "id": "{n} yang membaca dengan masukan yang dibuat untuk memancing reaksi",
    },
    "impact.changes_state": {
        "en": "{n} that used the target's own functions that write",
        "id": "{n} yang memakai fungsi tulis milik target",
    },
    "impact.destructive": {
        "en": "{n} made to break in or break",
        "id": "{n} yang dibuat untuk menerobos atau merusak",
    },
    "method.scheduled": {
        "en": " {n} of the scans ran on a schedule a person approved once.",
        "id": " {n} dari pemindaian berjalan menurut jadwal yang disetujui seseorang satu kali.",
    },
    "method.findings_all": {
        "en": " A person confirmed or acted on each of the {n} findings reported.",
        "id": " Seseorang mengonfirmasi atau menindaklanjuti setiap dari {n} temuan yang "
        "dilaporkan.",
    },
    "method.findings_some": {
        "en": " Of the {n} findings reported, a person confirmed or acted on {person}; the "
        "others are reported as the engine established them, each with the request and the "
        "answer that showed it.",
        "id": " Dari {n} temuan yang dilaporkan, {person} dikonfirmasi atau ditindaklanjuti "
        "oleh seseorang; yang lain dilaporkan sebagaimana ditetapkan oleh mesin, masing-masing "
        "dengan permintaan dan jawaban yang menunjukkannya.",
    },
    "method.findings_none": {
        "en": " The {n} findings reported are as the engine established them, each with the "
        "request and the answer that showed it; a person has not yet confirmed them.",
        "id": " {n} temuan yang dilaporkan adalah sebagaimana ditetapkan oleh mesin, "
        "masing-masing dengan permintaan dan jawaban yang menunjukkannya; belum ada yang "
        "dikonfirmasi oleh seseorang.",
    },
    "method.model_proposals": {
        "en": " A model drafted {n} proposals (ratings, plans of tests or texts) that a person "
        "approved before they were used. The engine, not a model, sent every request.",
        "id": " Sebuah model menyusun {n} usulan (penilaian, rencana pengujian, atau teks) yang "
        "disetujui seseorang sebelum digunakan. Mesin, bukan model, yang mengirim setiap "
        "permintaan.",
    },
    "method.rounds": {
        "en": " Where a target was assessed as a pentest, the work ran in rounds: each was "
        "designed from the results of those before it and approved by a person before it ran. "
        "The test coverage appendix lists them.",
        "id": " Bila sebuah target dinilai sebagai pentest, pekerjaan berjalan dalam putaran: "
        "setiap putaran dirancang dari hasil putaran sebelumnya dan disetujui oleh seseorang "
        "sebelum dijalankan. Lampiran cakupan pengujian mencantumkannya.",
    },
    # Said only of a report where it happened: rounds a person approved ahead
    # of time, and a model that put a run's tests in an order.
    "method.engagement": {
        "en": " {n} of those rounds ran inside an engagement: a person approved its limits once "
        "— how many rounds, how many requests, which tests — and the rounds inside them were "
        "started in that person's name.",
        "id": " {n} dari putaran itu berjalan di dalam sebuah engagement: seseorang menyetujui "
        "batasnya satu kali — jumlah putaran, jumlah permintaan, pengujian yang mana — dan "
        "putaran di dalam batas itu dimulai atas nama orang tersebut.",
    },
    "method.composer": {
        "en": " In rounds the project's Rules of Engagement allowed it for, a model wrote "
        "requests: {steps} of them were sent, as {n} requests in all. Each was checked against "
        "the engine's rules before it was sent, went through the scan like any other request, "
        "and what its answer showed was decided by the engine's own code — nothing a model "
        "said is a finding. Every one is kept.",
        "id": " Pada putaran yang diizinkan oleh Rules of Engagement proyek, sebuah model "
        "menulis permintaan: {steps} di antaranya dikirim, seluruhnya {n} permintaan. "
        "Masing-masing diperiksa terhadap aturan mesin sebelum dikirim, dikirim melalui "
        "pemindaian seperti permintaan lain, dan apa yang ditunjukkan jawabannya diputuskan "
        "oleh kode mesin sendiri — tidak ada pernyataan model yang menjadi temuan. Semuanya "
        "disimpan.",
    },
    "method.design": {
        "en": " The application's design document states {n} rules that a person reviewed "
        "and approved for this test — who may do what, whose an object is, what a field may "
        "hold. The scans tested {tested} of them: {held} were held and {broken} were not.",
        "id": " Dokumen desain aplikasi menyatakan {n} aturan yang telah ditinjau dan "
        "disetujui seseorang untuk pengujian ini — siapa boleh melakukan apa, milik siapa "
        "sebuah objek, apa yang boleh diisi pada sebuah isian. Pemindaian menguji {tested} di "
        "antaranya: {held} dipatuhi dan {broken} tidak.",
    },
    "method.design_not_held": {
        "en": " Not held: {rules}.",
        "id": " Tidak dipatuhi: {rules}.",
    },
    "method.design_rule": {
        "en": "rule {number} — \u201c{says}\u201d{where}",
        "id": "aturan {number} — \u201c{says}\u201d{where}",
    },
    "method.design_rest": {
        "en": " {n} were not tested — no account was given for the role a rule names, the "
        "function it is about is not known, or testing it would change the target and the "
        "scans did not carry that authorization — and {person} are for a person to test by "
        "hand. Nothing is said of those here.",
        "id": " {n} tidak diuji — tidak ada akun yang diberikan untuk peran yang disebut "
        "aturan, fungsi yang dimaksud tidak dikenal, atau pengujiannya akan mengubah target "
        "sedangkan pemindaian tidak membawa otorisasi itu — dan {person} perlu diuji manual "
        "oleh seseorang. Laporan ini tidak menyatakan apa pun tentang aturan-aturan itu.",
    },
    "method.places": {
        "en": " The scans knew {known} places of the target a value can be put in — a "
        "parameter, a field, a cookie, a header, a part of a path — and a test got through at "
        "{tested} of them.",
        "id": " Pemindaian mengenal {known} tempat pada target yang dapat diisi sebuah nilai — "
        "parameter, isian, cookie, header, bagian dari path — dan sebuah pengujian berhasil "
        "dijalankan di {tested} di antaranya.",
    },
    "method.places_not": {
        "en": " {n} were not tested: beyond the number of places one check is tried at, under "
        "a path the scan leaves alone, in need of an authorization the scans did not carry, or "
        "not reached before a run ended. Nothing is said of them here; each is listed with its "
        "reason in the coverage ledger of its scan.",
        "id": " {n} tidak diuji: melebihi jumlah tempat yang dicoba satu pemeriksaan, berada di "
        "bawah path yang tidak disentuh pemindaian, memerlukan otorisasi yang tidak dibawa "
        "pemindaian, atau belum tercapai ketika pemindaian berakhir. Laporan ini tidak "
        "menyatakan apa pun tentang tempat-tempat itu; masing-masing tercantum beserta "
        "alasannya dalam buku cakupan pemindaiannya.",
    },
    "method.director": {
        "en": " In {n} places a model chose the order in which a scan ran tests its plan "
        "already allowed; it was shown no data of the target, could add no test and sent "
        "nothing, and each choice is kept.",
        "id": " Di {n} tempat, sebuah model memilih urutan pengujian yang sudah diizinkan oleh "
        "rencana pemindaian; model tidak diperlihatkan data target, tidak dapat menambah "
        "pengujian dan tidak mengirim apa pun, dan setiap pilihan disimpan.",
    },
    # The families of tests a round holds (app/scanning/families.py).
    "fam.recon": {"en": "reconnaissance", "id": "pengintaian"},
    "fam.enumeration": {
        "en": "directories and sensitive files",
        "id": "direktori dan berkas sensitif",
    },
    "fam.network_services": {"en": "network services", "id": "layanan jaringan"},
    "fam.input_tests": {"en": "input tests", "id": "uji masukan"},
    "fam.active_sql_injection": {"en": "SQL injection", "id": "injeksi SQL"},
    "fam.command_injection": {"en": "command injection", "id": "injeksi perintah"},
    "fam.brute_force": {"en": "default passwords", "id": "kata sandi bawaan"},
    "fam.file_upload_abuse": {"en": "file upload", "id": "unggah berkas"},
    "fam.api_access_control": {"en": "API access control", "id": "kontrol akses API"},
    "fam.api_input_validation": {"en": "API input validation", "id": "validasi masukan API"},
    "fam.nuclei": {"en": "Nuclei templates", "id": "templat Nuclei"},
    "fam.zap": {"en": "ZAP passive scan", "id": "pemindaian pasif ZAP"},
    "fam.zap_active": {"en": "ZAP active scan", "id": "pemindaian aktif ZAP"},
    "fam.graphql_fields": {
        "en": "GraphQL fields, asked by POST",
        "id": "field GraphQL, ditanyakan dengan POST",
    },
    "fam.graphql_mutations": {"en": "GraphQL mutations", "id": "mutasi GraphQL"},
    "fam.model_requests": {
        "en": "requests a model writes",
        "id": "permintaan yang ditulis sebuah model",
    },
    "mth.summary": {
        "en": "{tested} tested · {partly} partly · {finding} with findings · {open} not tested",
        "id": "{tested} diuji · {partly} sebagian · {finding} dengan temuan · {open} belum diuji",
    },
    "compliance.text": {
        "en": (
            "The controls the findings in this report bear on, as the assessment team "
            "mapped them. Whether a requirement applies to a system depends on its scope; "
            "a control that is not listed is not thereby met."
        ),
        "id": (
            "Kontrol yang terkait dengan temuan dalam laporan ini, sebagaimana dipetakan "
            "oleh tim penilai. Berlaku atau tidaknya suatu persyaratan bagi sebuah sistem "
            "bergantung pada ruang lingkupnya; kontrol yang tidak tercantum tidak berarti "
            "telah terpenuhi."
        ),
    },
    "pack.title": {"en": "Audit pack", "id": "Paket audit"},
    "pack.made": {"en": "Made", "id": "Dibuat"},
    "pack.intro": {
        "en": (
            "What the records hold of this security test: that it was authorized, who "
            "decided each step and when, what was tested, what was found and what became "
            "of it. Every file is as it was stored; findings, evidence and proof were "
            "masked when they were written, and no stored credential is in the pack."
        ),
        "id": (
            "Isi catatan mengenai pengujian keamanan ini: bahwa pengujian diotorisasi, "
            "siapa yang memutuskan setiap langkah dan kapan, apa yang diuji, apa yang "
            "ditemukan, dan bagaimana kelanjutannya. Setiap berkas sebagaimana disimpan; "
            "temuan, bukti, dan pembuktian telah disamarkan saat ditulis, dan tidak ada "
            "kredensial tersimpan di dalam paket."
        ),
    },
    "pack.contents": {"en": "What is in it", "id": "Isi paket"},
    "pack.folder": {"en": "Folder", "id": "Folder"},
    "pack.holds": {"en": "Holds", "id": "Berisi"},
    "pack.files": {"en": "Files", "id": "Berkas"},
    "pack.file": {"en": "File", "id": "Berkas"},
    "pack.bytes": {"en": "Bytes", "id": "Byte"},
    "pack.every_file": {"en": "Every file, and its hash", "id": "Setiap berkas dan hash-nya"},
    "pack.hash_note": {
        "en": (
            "The same list is in manifest.json. The hash of manifest.json itself is in the "
            "audit log, in the entry that records this pack being made: a pack shown later "
            "can be told from one that was changed."
        ),
        "id": (
            "Daftar yang sama ada di manifest.json. Hash manifest.json sendiri tercatat di "
            "log audit, pada entri yang mencatat pembuatan paket ini: paket yang ditunjukkan "
            "kemudian dapat dibedakan dari paket yang telah diubah."
        ),
    },
    "pack.chain": {"en": "The audit chain", "id": "Rantai audit"},
    "pack.chain_ok": {
        "en": "When this pack was made, the installation's audit chain verified: {n} entries, "
        "each carrying the hash of the one before it.",
        "id": "Saat paket ini dibuat, rantai audit instalasi terverifikasi: {n} entri, "
        "masing-masing membawa hash entri sebelumnya.",
    },
    "pack.chain_broken": {
        "en": "WHEN THIS PACK WAS MADE, THE AUDIT CHAIN DID NOT VERIFY: entry {bad} is not "
        "what its hash says ({n} entries in all). The records in this pack cannot be relied "
        "on as unaltered.",
        "id": "SAAT PAKET INI DIBUAT, RANTAI AUDIT TIDAK TERVERIFIKASI: entri {bad} tidak "
        "sesuai dengan hash-nya (seluruhnya {n} entri). Catatan dalam paket ini tidak dapat "
        "diandalkan sebagai tidak berubah.",
    },
    "pack.chain_note": {
        "en": (
            "The audit chain is one chain for the whole installation. This project's "
            "entries are a part of it and cannot be verified alone: the pack carries each "
            "entry's own hash and the hash of the entry before it, and the result of "
            "verifying the whole chain at the moment the pack was made."
        ),
        "id": (
            "Rantai audit adalah satu rantai untuk seluruh instalasi. Entri proyek ini "
            "merupakan bagian darinya dan tidak dapat diverifikasi tersendiri: paket "
            "memuat hash setiap entri dan hash entri sebelumnya, serta hasil verifikasi "
            "seluruh rantai pada saat paket dibuat."
        ),
    },
    "pack.no_matrix": {
        "en": "The coverage matrix does not apply to this project's targets.",
        "id": "Matriks cakupan tidak berlaku bagi target proyek ini.",
    },
    "pack.part.authorization": {
        "en": "The Rules of Engagement as uploaded, who signed and uploaded it, the window, "
        "each grant, and every change to the project",
        "id": "Rules of Engagement sebagaimana diunggah, siapa yang menandatangani dan "
        "mengunggahnya, jangka waktu, setiap izin, dan setiap perubahan proyek",
    },
    "pack.part.targets": {
        "en": "Per target: how ownership was verified, every attempt, the letter; the kind "
        "of login and the accounts by label — never a secret",
        "id": "Per target: cara kepemilikan diverifikasi, setiap percobaan, suratnya; jenis "
        "login dan akun menurut labelnya — tanpa rahasia apa pun",
    },
    "pack.part.scans": {
        "en": "Per scan: the plan as approved, who asked for it, who approved or rejected "
        "it and when, what ran and what it could not do; pentests; AI proposals and who "
        "reviewed each",
        "id": "Per pemindaian: rencana sebagaimana disetujui, siapa yang memintanya, siapa "
        "yang menyetujui atau menolaknya dan kapan, apa yang dijalankan dan apa yang tidak "
        "dapat dilakukan; pentest; proposal AI dan siapa yang meninjaunya",
    },
    "pack.part.coverage": {
        "en": "The coverage matrix per target, with each mark a person made",
        "id": "Matriks cakupan per target, dengan setiap tanda yang dibuat orang",
    },
    "pack.part.findings": {
        "en": "The tracker; each finding with its history from the audit log, the "
        "request and answer kept as its proof, and the mappings it was issued under; the "
        "standards and versions used",
        "id": "Tracker; setiap temuan dengan riwayatnya dari log audit, permintaan dan "
        "jawaban yang disimpan sebagai buktinya, serta pemetaan saat temuan dicatat; standar "
        "dan versi yang digunakan",
    },
    "pack.part.reports": {
        "en": "The newest report of each kind, as it was generated",
        "id": "Laporan terbaru dari setiap jenis, sebagaimana dihasilkan",
    },
    "pack.part.audit": {
        "en": "The project's audit entries, with their hashes",
        "id": "Entri audit proyek, beserta hash-nya",
    },
    "pack.count.targets": {"en": "Targets", "id": "Target"},
    "pack.count.audit_entries": {"en": "Audit entries", "id": "Entri audit"},
    "pack.count.roe_document": {"en": "Rules of Engagement on file", "id": "Dokumen RoE tersimpan"},
    "pack.count.verification_attempts": {
        "en": "Ownership verification attempts",
        "id": "Percobaan verifikasi kepemilikan",
    },
    "pack.count.scans": {"en": "Scans", "id": "Pemindaian"},
    "pack.count.pentests": {"en": "Pentests", "id": "Pentest"},
    "pack.count.ai_proposals": {"en": "AI proposals", "id": "Proposal AI"},
    "pack.count.findings": {"en": "Findings", "id": "Temuan"},
    "pack.count.findings_no_longer_observed": {
        "en": "Findings no longer observed",
        "id": "Temuan yang tidak lagi teramati",
    },
    "pack.count.leads_not_confirmed": {
        "en": "Leads (reported, not confirmed; not among the findings)",
        "id": "Petunjuk (dilaporkan, belum dikonfirmasi; bukan bagian dari temuan)",
    },
    "pack.count.proof_exchanges": {
        "en": "Requests and answers kept as proof",
        "id": "Permintaan dan jawaban yang disimpan sebagai bukti",
    },
    "pack.count.reports": {"en": "Reports", "id": "Laporan"},
    "compliance.duty": {
        "en": "What this test serves",
        "id": "Kewajiban yang dipenuhi pengujian ini",
    },
    "compliance.duty_text": {
        "en": (
            "The provisions, among the frameworks this project is held to, under which "
            "security testing of this kind is due. Whether this test meets one of them — "
            "who must carry it out, how often, what must be reported and to whom — is for "
            "the organization and its compliance function to judge: this is not legal advice."
        ),
        "id": (
            "Ketentuan, di antara kerangka yang berlaku bagi proyek ini, yang mewajibkan "
            "pengujian keamanan semacam ini. Apakah pengujian ini memenuhi salah satunya — "
            "siapa yang harus melaksanakannya, seberapa sering, apa yang harus dilaporkan "
            "dan kepada siapa — dinilai oleh organisasi dan fungsi kepatuhannya: ini bukan "
            "nasihat hukum."
        ),
    },
    "compliance.read_in": {
        "en": "The rules were read in the regulators' own published texts on 21 November 2026:",
        "id": "Ketentuan dibaca dari naskah terbitan regulator sendiri pada 21 November 2026:",
    },
    "sec.ojk_annex": {
        "en": "Result of the security test, in OJK's reporting format",
        "id": "Hasil pengujian keamanan siber berdasarkan analisis kerentanan",
    },
    "ojk.text": {
        "en": (
            "What this report holds of a vulnerability-based security test, in the order "
            "a commercial bank reports one to OJK with its yearly report on the state of "
            "its IT (PADK OJK 1/2026, Format 3.2.14). A draft for the bank to complete: "
            "what only the bank knows is marked."
        ),
        "id": (
            "Isi laporan ini mengenai pengujian keamanan siber berdasarkan analisis "
            "kerentanan, dalam urutan yang dilaporkan bank umum kepada OJK bersama laporan "
            "kondisi terkini penyelenggaraan TI (PADK OJK 1/2026, Format 3.2.14). Sebuah "
            "draf untuk dilengkapi bank: hal yang hanya diketahui bank diberi tanda."
        ),
    },
    "ojk.scope": {"en": "Scope of the test", "id": "Informasi ruang lingkup pengujian"},
    "ojk.asset": {"en": "Asset tested", "id": "Aset yang diuji"},
    "ojk.address": {"en": "Address", "id": "Alamat"},
    "ojk.environment": {"en": "Environment", "id": "Lingkungan"},
    "ojk.environment_unknown": {
        "en": "development or production — for the bank to state",
        "id": "development atau production — diisi oleh bank",
    },
    "ojk.method_grey": {
        "en": (
            "Purpose: to find vulnerabilities in the assets above within the authorized "
            "scope and window. Method: grey box — tested from outside, with accounts the "
            "owner supplied; no source code or design documents were used."
        ),
        "id": (
            "Tujuan: menemukan kerentanan pada aset di atas dalam ruang lingkup dan jangka "
            "waktu yang diotorisasi. Metode: grey box — diuji dari luar, dengan akun yang "
            "disediakan pemilik; kode sumber dan dokumen rancangan tidak digunakan."
        ),
    },
    "ojk.method_black": {
        "en": (
            "Purpose: to find vulnerabilities in the assets above within the authorized "
            "scope and window. Method: black box — tested from outside, without accounts, "
            "source code or design documents."
        ),
        "id": (
            "Tujuan: menemukan kerentanan pada aset di atas dalam ruang lingkup dan jangka "
            "waktu yang diotorisasi. Metode: black box — diuji dari luar, tanpa akun, kode "
            "sumber, maupun dokumen rancangan."
        ),
    },
    "ojk.findings": {
        "en": "Findings, their criticality and their follow-up",
        "id": "Informasi temuan, tingkat kritikalitas, dan status tindak lanjut",
    },
    "ojk.finding": {"en": "Finding", "id": "Temuan"},
    "ojk.criticality": {"en": "Criticality", "id": "Tingkat kritikalitas"},
    "ojk.follow_up": {"en": "Follow-up status", "id": "Status tindak lanjut"},
    "ojk.impact": {
        "en": (
            "Summary of the findings' impact on the continuity of the bank's business: for "
            "the bank to state. Each finding's technical impact is in its detail above."
        ),
        "id": (
            "Ringkasan dampak temuan terhadap kelangsungan bisnis bank: diisi oleh bank. "
            "Dampak teknis setiap temuan ada pada rinciannya di atas."
        ),
    },
    "ojk.support": {
        "en": "Supporting information (attached)",
        "id": "Informasi pendukung lain (dilampirkan)",
    },
    "ojk.support_text": {
        "en": (
            "This technical report: scope and coverage, each finding with its evidence and "
            "the request that showed it, and the test-coverage matrix."
        ),
        "id": (
            "Laporan teknis ini: ruang lingkup dan cakupan, setiap temuan beserta buktinya "
            "dan permintaan yang menunjukkannya, serta matriks cakupan pengujian."
        ),
    },
    "compliance.control": {"en": "Control", "id": "Kontrol"},
    "compliance.requirement": {"en": "What it requires", "id": "Yang dipersyaratkan"},
    "compliance.findings": {"en": "Findings", "id": "Temuan"},
    "compliance.worst": {"en": "Worst", "id": "Terparah"},
    "n.control.one": {"en": "{n} control", "id": "{n} kontrol"},
    "n.control.many": {"en": "{n} controls", "id": "{n} kontrol"},
    "sec.contents": {"en": "Contents", "id": "Daftar isi"},
    "sec.changes": {"en": "What changed", "id": "Apa yang berubah"},
    # Executive narrative
    "exec.rating": {
        "en": "Overall risk is rated {rating}.",
        "id": "Risiko keseluruhan dinilai {rating}.",
    },
    "exec.open": {
        "en": "{open} remain open across {targets} ({breakdown}).",
        "id": "{open} masih terbuka pada {targets} ({breakdown}).",
    },
    "exec.urgent": {
        "en": "{n} critical or high severity issue(s) should be fixed first, within 7–30 days.",
        "id": "{n} masalah dengan keparahan kritis atau tinggi harus diperbaiki terlebih dahulu, "
        "dalam 7–30 hari.",
    },
    "exec.medium": {
        "en": "No critical or high severity issues were found; fix the {n} medium finding(s) "
        "within 90 days.",
        "id": "Tidak ditemukan masalah dengan keparahan kritis atau tinggi; perbaiki {n} temuan "
        "sedang dalam 90 hari.",
    },
    "exec.hardening": {
        "en": "No critical or high severity issues were found; the open items are hardening "
        "improvements.",
        "id": "Tidak ditemukan masalah dengan keparahan kritis atau tinggi; butir yang terbuka "
        "adalah perbaikan penguatan.",
    },
    "exec.theme": {
        "en": "The most common weakness is {name} ({n}).",
        "id": "Kelemahan yang paling sering adalah {name} ({n}).",
    },
    "exec.progress": {
        "en": "{pct}% of actionable findings have been remediated or formally risk-accepted.",
        "id": "{pct}% temuan yang dapat ditindaklanjuti telah diperbaiki atau diterima sebagai "
        "risiko secara formal.",
    },
    "exec.not_observed": {
        "en": "{n} earlier finding(s) were not reported by the latest scan; verify and close them "
        "(see the last section).",
        "id": "{n} temuan sebelumnya tidak dilaporkan oleh pemindaian terakhir; verifikasi dan "
        "tutup (lihat bagian terakhir).",
    },
    "exec.more": {
        "en": "{n} more open finding(s) are listed in the technical report.",
        "id": "{n} temuan terbuka lainnya tercantum dalam laporan teknis.",
    },
    "exec.info_only": {
        "en": "Only informational observations are open. Review them to confirm each is expected.",
        "id": "Hanya observasi informasional yang terbuka. Tinjau untuk memastikan masing-masing "
        "memang diharapkan.",
    },
    # Tiles
    "tile.open": {"en": "Open findings", "id": "Temuan terbuka"},
    "tile.of_total": {"en": "of {n} in this report", "id": "dari {n} dalam laporan ini"},
    "tile.urgent": {"en": "Critical + high", "id": "Kritis + tinggi"},
    "tile.urgent_sub": {"en": "open, fix first", "id": "terbuka, perbaiki dulu"},
    "tile.remediated": {"en": "Remediated", "id": "Diperbaiki"},
    "tile.remediated_sub": {"en": "or risk-accepted", "id": "atau risiko diterima"},
    "tile.targets": {"en": "Targets", "id": "Target"},
    "tile.targets_sub": {"en": "ownership verified", "id": "kepemilikan terverifikasi"},
    "tile.scans": {"en": "Scans run", "id": "Pemindaian"},
    "tile.requests": {"en": "{n} requests, latest run", "id": "{n} permintaan, terakhir"},
    # Charts
    "chart.by_severity": {"en": "Open findings by severity", "id": "Temuan terbuka per keparahan"},
    "chart.by_severity_cap": {
        "en": "Darker red is more severe; gray is informational.",
        "id": "Merah lebih gelap berarti lebih parah; abu-abu berarti informasional.",
    },
    "chart.status": {"en": "Remediation status", "id": "Status perbaikan"},
    "chart.status_cap": {
        "en": "All {n} findings in this report.",
        "id": "Seluruh {n} temuan dalam laporan ini.",
    },
    "chart.meter": {
        "en": "{pct}% remediated or risk-accepted",
        "id": "{pct}% diperbaiki atau risiko diterima",
    },
    "chart.categories": {"en": "Top weaknesses", "id": "Kelemahan teratas"},
    # The findings by category of the OWASP Top 10 (app/top10.py).
    "top10.title": {"en": "Findings by {list}", "id": "Temuan menurut {list}"},
    "top10.text": {
        "en": (
            "Each finding is counted in the category OWASP's own list puts its weakness "
            "(CWE) in. False positives are left out. A finding's detail names its category "
            "of both editions of the list."
        ),
        "id": (
            "Setiap temuan dihitung pada kategori tempat daftar OWASP sendiri menempatkan "
            "kelemahannya (CWE). Positif palsu tidak dihitung. Rincian temuan menyebut "
            "kategorinya pada kedua edisi daftar."
        ),
    },
    "top10.tested_text": {
        "en": (
            "A category with no finding is not thereby sound. The last column says how far "
            "it was tested: by the test cases of the method that look for a weakness the "
            "list puts in the category, counted once per target, and where each stands. "
            "A category no test case looks for says so."
        ),
        "id": (
            "Kategori tanpa temuan belum tentu aman. Kolom terakhir menyatakan sejauh mana "
            "kategori itu diuji: menurut kasus uji metode yang mencari kelemahan yang "
            "ditempatkan daftar pada kategori tersebut, dihitung sekali per target, beserta "
            "status masing-masing. Kategori yang tidak dicari oleh kasus uji mana pun "
            "dinyatakan demikian."
        ),
    },
    "top10.tested": {"en": "Tested", "id": "Diuji"},
    "top10.testing.findings": {"en": "Findings filed", "id": "Ada temuan"},
    "top10.testing.tested": {"en": "Tested, nothing found", "id": "Diuji, tanpa temuan"},
    "top10.testing.partly": {
        "en": "Tested in part, nothing found",
        "id": "Diuji sebagian, tanpa temuan",
    },
    "top10.testing.not_tested": {"en": "Not tested", "id": "Belum diuji"},
    "top10.testing.person": {"en": "For a person to test", "id": "Untuk diuji oleh orang"},
    "top10.testing.no_case": {
        "en": "No test case: for a person to assess",
        "id": "Tidak ada kasus uji: untuk dinilai oleh orang",
    },
    "top10.cases": {
        "en": "Test cases: {tested} tested, {partly} in part, {untested} not tested",
        "id": "Kasus uji: {tested} diuji, {partly} sebagian, {untested} belum diuji",
    },
    "top10.category": {"en": "Category", "id": "Kategori"},
    "top10.findings": {"en": "Findings", "id": "Temuan"},
    "top10.open": {"en": "Open", "id": "Terbuka"},
    "top10.worst": {"en": "Worst", "id": "Terparah"},
    "top10.refs": {"en": "References", "id": "Referensi"},
    "top10.unfiled.one": {
        "en": "{n} finding is in no category of this list.",
        "id": "{n} temuan tidak termasuk kategori mana pun pada daftar ini.",
    },
    "top10.unfiled.many": {
        "en": "{n} findings are in no category of this list.",
        "id": "{n} temuan tidak termasuk kategori mana pun pada daftar ini.",
    },
    "chart.categories_cap": {"en": "Open findings per CWE.", "id": "Temuan terbuka per CWE."},
    "chart.none_open": {"en": "No open findings.", "id": "Tidak ada temuan terbuka."},
    "chart.matrix": {"en": "Risk matrix", "id": "Matriks risiko"},
    "chart.matrix_cap": {
        "en": "Open findings by severity and confidence.",
        "id": "Temuan terbuka per keparahan dan keyakinan.",
    },
    "conf.high": {"en": "High", "id": "Tinggi"},
    "conf.medium": {"en": "Medium", "id": "Sedang"},
    "conf.low": {"en": "Low", "id": "Rendah"},
    # Status groups
    "group.open": {"en": "Open", "id": "Terbuka"},
    "group.in_remediation": {"en": "In remediation", "id": "Dalam perbaikan"},
    "group.resolved": {"en": "Resolved", "id": "Selesai"},
    "group.risk_accepted": {"en": "Risk accepted", "id": "Risiko diterima"},
    "group.false_positive": {"en": "False positive", "id": "Positif palsu"},
    # Fields
    "fld.ref": {"en": "Ref", "id": "Ref"},
    "fld.action": {"en": "Recommended action", "id": "Tindakan yang disarankan"},
    "fld.due": {"en": "Fix by", "id": "Perbaiki dalam"},
    "fld.seen": {"en": "Last seen", "id": "Terakhir terlihat"},
    "fld.engine": {"en": "Found by", "id": "Ditemukan oleh"},
    "fld.affected": {"en": "Also at", "id": "Juga di"},
    "fld.affected_more": {"en": "and {n} more", "id": "dan {n} lagi"},
    "fld.manual": {"en": "manual entry", "id": "entri manual"},
    "fld.fix_note": {"en": "Remediation notes", "id": "Catatan perbaikan"},
    # A finding's retests on record (app/retests.py), one row each.
    "fld.retests": {"en": "Retest record", "id": "Catatan uji ulang"},
    "retest.col.when": {"en": "When", "id": "Kapan"},
    "retest.col.how": {"en": "How", "id": "Cara"},
    "retest.col.by": {"en": "By", "id": "Oleh"},
    "retest.col.round": {"en": "Round", "id": "Putaran"},
    "retest.col.outcome": {"en": "Outcome", "id": "Hasil"},
    "retest.kind.engine": {"en": "The check, run again", "id": "Pemeriksaan dijalankan lagi"},
    "retest.kind.plan": {
        "en": "A scan aimed at the finding",
        "id": "Pemindaian yang diarahkan ke temuan",
    },
    "retest.kind.person": {"en": "By hand", "id": "Secara manual"},
    "retest.outcome.fixed": {"en": "Not seen again", "id": "Tidak terlihat lagi"},
    "retest.outcome.still_there": {"en": "Seen again", "id": "Terlihat lagi"},
    "retest.outcome.inconclusive": {"en": "No verdict", "id": "Tanpa putusan"},
    "retest.outcome.pending": {"en": "Not finished", "id": "Belum selesai"},
    "retest.status": {"en": "Status {before} → {after}", "id": "Status {before} → {after}"},
    "retest.note": {
        "en": "A retest by hand is the retester's own account. Whoever is named started the retest "
        "or carried it out.",
        "id": "Uji ulang secara manual adalah keterangan penguji ulang sendiri. Orang yang disebut "
        "memulai uji ulang atau melakukannya.",
    },
    "engine.baseline": {"en": "RiftScope checks", "id": "Pemeriksaan RiftScope"},
    "engine.nuclei": {"en": "Nuclei", "id": "Nuclei"},
    "engine.zap": {"en": "OWASP ZAP", "id": "OWASP ZAP"},
    "engine.apk": {"en": "APK analysis", "id": "Analisis APK"},
    "profile.quick": {"en": "Quick", "id": "Cepat"},
    "profile.full": {"en": "Full", "id": "Lengkap"},
    "profile.focus": {"en": "Focus", "id": "Fokus"},
    "profile.apk": {"en": "APK analysis", "id": "Analisis APK"},
    "profile.ipa": {"en": "IPA analysis", "id": "Analisis IPA"},
    "intensity.passive": {"en": "Passive", "id": "Pasif"},
    "intensity.active": {"en": "Active", "id": "Aktif"},
    "intensity.thorough": {"en": "Thorough", "id": "Menyeluruh"},
    "intensity.safe": {"en": "Active", "id": "Aktif"},
    # Fix-by windows and urgency labels by priority
    "due.p1": {"en": "7 days", "id": "7 hari"},
    "due.p2": {"en": "30 days", "id": "30 hari"},
    "due.p3": {"en": "90 days", "id": "90 hari"},
    "due.p4": {"en": "180 days", "id": "180 hari"},
    "urgency.p1": {"en": "Immediate", "id": "Segera"},
    "urgency.p2": {"en": "Short term", "id": "Jangka pendek"},
    "urgency.p3": {"en": "Medium term", "id": "Jangka menengah"},
    "urgency.p4": {"en": "Planned hardening", "id": "Penguatan terencana"},
    # Coverage
    "cov.scans": {"en": "Scans", "id": "Pemindaian"},
    "cov.last": {"en": "Latest scan", "id": "Pemindaian terakhir"},
    "cov.profile": {"en": "Profile", "id": "Profil"},
    "cov.checks": {"en": "Checks run", "id": "Pemeriksaan"},
    "cov.requests": {"en": "Requests", "id": "Permintaan"},
    "not_observed.text": {
        "en": "These findings were reported by an earlier scan but not by the latest one. They "
        "are excluded from the figures above. Confirm each is fixed (a retest closes it) or "
        "find out why the latest scan could not reach it.",
        "id": "Temuan ini dilaporkan oleh pemindaian sebelumnya tetapi tidak oleh pemindaian "
        "terakhir, dan tidak dihitung dalam angka di atas. Pastikan masing-masing sudah "
        "diperbaiki (uji ulang akan menutupnya) atau cari tahu mengapa pemindaian terakhir tidak "
        "menjangkaunya.",
    },
    # Definitions
    "def.sev_title": {"en": "Severity (CVSS 4.0)", "id": "Keparahan (CVSS 4.0)"},
    "def.prio_title": {"en": "Priority & fix window", "id": "Prioritas & jendela perbaikan"},
    "def.critical": {
        "en": "9.0–10.0. Direct compromise of systems or data with little effort.",
        "id": "9.0–10.0. Kompromi langsung atas sistem atau data dengan sedikit usaha.",
    },
    "def.high": {
        "en": "7.0–8.9. Exploitable weakness with significant impact.",
        "id": "7.0–8.9. Kelemahan yang dapat dieksploitasi dengan dampak signifikan.",
    },
    "def.medium": {
        "en": "4.0–6.9. Weakness that needs conditions or chaining to exploit.",
        "id": "4.0–6.9. Kelemahan yang memerlukan kondisi atau rangkaian untuk dieksploitasi.",
    },
    "def.low": {
        "en": "0.1–3.9. Hardening gap with limited impact on its own.",
        "id": "0.1–3.9. Celah penguatan dengan dampak terbatas bila berdiri sendiri.",
    },
    "def.info": {
        "en": "No direct risk. An observation recorded for context.",
        "id": "Tidak ada risiko langsung. Observasi yang dicatat sebagai konteks.",
    },
    "def.cvss": {
        "en": "The engine proposes a CVSS 4.0 vector and a priority; a reviewer confirms both. "
        "Priority also weighs confidence and data sensitivity.",
        "id": "Mesin mengusulkan vektor CVSS 4.0 dan prioritas; peninjau mengonfirmasi keduanya. "
        "Prioritas juga mempertimbangkan keyakinan dan sensitivitas data.",
    },
    # Mitigation sources
    "src.header": {"en": "Header hardening", "id": "Penguatan header"},
    "src.component": {"en": "Vulnerable component", "id": "Komponen rentan"},
    "src.library": {"en": "Resolution library", "id": "Pustaka resolusi"},
    "src.engine": {"en": "Scan engine guidance", "id": "Panduan mesin pemindai"},
    "src.informational": {"en": "Informational", "id": "Informasional"},
    "src.generic": {"en": "General guidance", "id": "Panduan umum"},
    "mit.header.title": {"en": "Send the {header} header", "id": "Kirim header {header}"},
    "mit.header.summary": {
        "en": "{header} is missing. It {why}.",
        "id": "{header} tidak ada. Header ini {why}.",
    },
    "mit.header.short": {
        "en": "Add the header at the reverse proxy, load balancer or CDN so every response "
        "carries it, without waiting for an application release.",
        "id": "Tambahkan header di reverse proxy, load balancer, atau CDN agar setiap respons "
        "membawanya, tanpa menunggu rilis aplikasi.",
    },
    "mit.header.permanent": {
        "en": "Set {header}: {value} in the application's response middleware (or the server "
        "configuration under version control), test it on staging, then deploy.",
        "id": "Atur {header}: {value} di middleware respons aplikasi (atau konfigurasi server "
        "yang dikelola versi), uji di staging, lalu terapkan.",
    },
    "mit.header.action": {
        "en": "Send {header}: {value} on every response.",
        "id": "Kirim {header}: {value} pada setiap respons.",
    },
    "mit.component.title": {
        "en": "Upgrade the vulnerable component",
        "id": "Perbarui komponen yang rentan",
    },
    "mit.component.summary": {
        "en": "A component with known vulnerabilities is in use.",
        "id": "Komponen dengan kerentanan yang diketahui sedang digunakan.",
    },
    "mit.component.short": {
        "en": "Restrict exposure of the affected service (network allowlist, WAF virtual patch) "
        "and hide version banners until the upgrade ships.",
        "id": "Batasi paparan layanan yang terdampak (allowlist jaringan, virtual patch WAF) dan "
        "sembunyikan banner versi hingga pembaruan diterapkan.",
    },
    "mit.component.permanent": {
        "en": "Upgrade to a release that fixes {cves} (see the vendor advisory), then retest.",
        "id": "Perbarui ke rilis yang memperbaiki {cves} (lihat advisori vendor), lalu uji ulang.",
    },
    "mit.component.action": {
        "en": "Upgrade the component to a version that fixes {cves}.",
        "id": "Perbarui komponen ke versi yang memperbaiki {cves}.",
    },
    "mit.engine.title": {"en": "Recommended fix", "id": "Perbaikan yang disarankan"},
    "mit.informational.title": {"en": "No fix required", "id": "Tidak perlu perbaikan"},
    "mit.informational.short": {
        "en": "Confirm the observation is expected for this system.",
        "id": "Pastikan observasi ini memang diharapkan untuk sistem ini.",
    },
    "mit.informational.permanent": {
        "en": "If it reveals more than intended (technology, versions, infrastructure), reduce "
        "what is exposed; otherwise record it as accepted.",
        "id": "Jika mengungkap lebih dari yang dimaksud (teknologi, versi, infrastruktur), kurangi "
        "yang terekspos; jika tidak, catat sebagai diterima.",
    },
    "mit.informational.action": {
        "en": "Review and confirm it is expected; no fix required.",
        "id": "Tinjau dan pastikan memang diharapkan; tidak perlu perbaikan.",
    },
    "mit.generic.title": {"en": "Investigate and fix", "id": "Selidiki dan perbaiki"},
    "mit.generic.short": {
        "en": "Validate the finding and limit exposure of the affected endpoint until it is fixed.",
        "id": "Validasi temuan dan batasi paparan endpoint yang terdampak hingga diperbaiki.",
    },
    "mit.generic.permanent": {
        "en": "Fix the root cause in the affected component following the CWE guidance and the "
        "vendor's advice, then request a retest.",
        "id": "Perbaiki akar masalah pada komponen yang terdampak mengikuti panduan CWE dan saran "
        "vendor, lalu minta uji ulang.",
    },
    "mit.generic.action": {
        "en": "Validate, fix the root cause, then retest.",
        "id": "Validasi, perbaiki akar masalah, lalu uji ulang.",
    },
    # Delta additions
    "delta.no_longer_observed": {
        "en": "No longer observed",
        "id": "Tidak lagi terlihat",
    },
    "delta.net": {
        "en": "Net change in open findings since the previous report: {n} "
        "({base} then, {now} now).",
        "id": "Perubahan bersih temuan terbuka sejak laporan sebelumnya: {n} "
        "({base} saat itu, {now} sekarang).",
    },
    "delta.closed_other": {
        "en": "False positive or otherwise closed",
        "id": "Positif palsu atau ditutup dengan cara lain",
    },
    "delta.other_changes": {
        "en": "Other status changes",
        "id": "Perubahan status lainnya",
    },
    "delta.removed": {
        "en": "{n} finding(s) open in the previous report are no longer on record: {titles}",
        "id": "{n} temuan yang terbuka pada laporan sebelumnya sudah tidak tercatat: {titles}",
    },
    # Tracker workbook
    "tracker.total": {"en": "Total", "id": "Total"},
    "tracker.classification": {"en": "Classification", "id": "Klasifikasi"},
}


# The remediation playbooks keep their (long) strings in their own module.
from app.reporting.remediation_text import STRINGS as _REMEDIATION_STRINGS  # noqa: E402

_STRINGS.update(_REMEDIATION_STRINGS)

# So do the firm's parts of a report: letterhead, a person's texts, testers,
# timeline, statement of coverage, limitations, who accepted which risk.
from app.reporting.firm_text import STRINGS as _FIRM_STRINGS  # noqa: E402

_STRINGS.update(_FIRM_STRINGS)

# And the cryptographic inventory's section (app/crypto_inventory.py).
from app.reporting.crypto_text import STRINGS as _CRYPTO_STRINGS  # noqa: E402

_STRINGS.update(_CRYPTO_STRINGS)


# What a report asked for and the tables did not hold: (key, lang). A report
# is still written, with the English text or the key in the gap, because a
# report that fails over one string helps nobody on the day it is due. But
# the gap is not silent: it is logged once, and tests/test_report_languages.py
# renders every kind of report in every language and expects this to stay
# empty.
_MISSED: set[tuple[str, str]] = set()


def missed() -> frozenset[tuple[str, str]]:
    """The strings asked for since start (or ``forget_missed``) that had no
    text in the language asked for."""
    return frozenset(_MISSED)


def forget_missed() -> None:
    _MISSED.clear()


def _miss(key: str, lang: str) -> None:
    if (key, lang) not in _MISSED:
        _MISSED.add((key, lang))
        log.warning("report text: no %r string for %r", lang, key)


def t(lang: str, key: str, **fmt) -> str:
    entry = _STRINGS.get(key)
    if entry is None:
        _miss(key, lang)
        return key
    s = entry.get(lang)
    if not s:
        _miss(key, lang)
        s = entry.get("en") or key
    return s.format(**fmt) if fmt else s


def epss_percent(value: float) -> str:
    """A probability as a percentage, never rounded up: 0.99999 is "99.9%",
    not "100.0%"; small ones keep their digits ("0.043%")."""
    pct = value * 100
    digits = 1 if pct >= 10 else 2 if pct >= 1 else 3
    factor = 10**digits
    return f"{math.floor(pct * factor + 1e-9) / factor:.{digits}f}%"


def attack_text(techniques: list[dict]) -> str:
    """A finding's ATT&CK techniques as one line: "T1190 Exploit
    Public-Facing Application; T1059 Command and Scripting Interpreter"."""
    return "; ".join(
        " ".join(x for x in (tq["id"], tq.get("name") or "") if x) for tq in techniques
    )


def _percentile(value: float | None) -> str:
    """A share of 0 to 1 as a percentile with one decimal, never rounded up."""
    return f"{math.floor(float(value or 0.0) * 1000 + 1e-9) / 10:.1f}"


def exploited_text(f: dict, lang: str, fmt_date) -> str:
    """How a report leads a finding on CISA's catalogue: with the catalogue's
    version and the day its CVE was added, where the finding keeps them."""
    if not f.get("known_exploited"):
        return ""
    version = str(f.get("known_exploited_catalog_version") or "")
    added = f.get("known_exploited_added_on")
    return t(
        lang,
        "epss.exploited",
        version=f" {version}" if version else "",
        added=t(lang, "epss.exploited_added", date=fmt_date(added)) if added else "",
    )


def epss_text(f: dict, lang: str, fmt_date) -> str:
    """What a report says of EPSS for a finding that names a CVE: the score
    the finding keeps, its percentile, the day it is "as of" (with its age
    when that is long ago) and the model that made it; or "not known" where it
    keeps none. Then, named as today's, what the feed in use says now, where
    that is something else. A finding on CISA's catalogue says so first.
    ``fmt_date`` formats an ISO date."""
    epss = f.get("epss") or {}
    lead = exploited_text(f, lang, fmt_date)
    several = len([c for c in str(f.get("cve") or "").split(",") if c.strip()]) > 1
    now = epss.get("now") if isinstance(epss.get("now"), dict) else None
    said = ""
    if now and now.get("score") is not None:
        said = t(
            lang,
            "epss.now",
            score=epss_percent(float(now["score"])),
            percentile=_percentile(now.get("percentile")),
        )
        if now.get("scored_on"):
            said += t(lang, "epss.now_on", date=fmt_date(now["scored_on"]))
    if not epss.get("known"):
        return lead + t(lang, "epss.unknown") + said
    text = t(
        lang,
        "epss.value",
        score=epss_percent(float(epss["score"])),
        percentile=_percentile(epss["percentile"]),
        date=fmt_date(epss.get("scored_on")),
    )
    if epss.get("stale") and epss.get("age_days") is not None:
        text += t(lang, "epss.age", n=epss["age_days"])
    if epss.get("model_version"):
        text += t(lang, "epss.model", version=epss["model_version"])
    of = ""
    if several:
        of = t(lang, "epss.of", cve=epss["cve"]) if epss.get("cve") else t(lang, "epss.highest")
    return lead + of + text + said


def cvss3_version(f: dict) -> str:
    """The CVSS version of the rating a finding carries beside its 4.0 one,
    as the dataset says it; read from the vector for a dataset from before
    the version was carried."""
    version = f.get("cvss3_version")
    if version is None:
        by_person = f.get("cvss3_by_person")
        version = "3.1" if by_person else cvss_version.declared(f.get("cvss3_vector"))
    return str(version)


def cvss3_label(f: dict, lang: str) -> str:
    """How a report names the rating a finding carries beside its 4.0 one: by
    the CVSS version the rating is in ("CVSS 3.1", "CVSS 3.0"), never "3.x"
    for a vector of another version. One a source gave in 2.0 or 4.0 is said
    to be the source's, so it is not read as the product's own 4.0 rating."""
    version = cvss3_version(f)
    name = cvss_version.label(version)
    if version and not version.startswith("3."):
        return t(lang, "fld.cvss_as_given", label=name)
    return name


def signed_off_text(f: dict, lang: str, fmt_date) -> str:
    """Who vouched for a finding and when, as a report says it."""
    if not f.get("signed_off_at"):
        return t(lang, "signed.none")
    when = fmt_date(f["signed_off_at"])
    said = f"{f['signed_off_by']}, {when}" if f.get("signed_off_by") else when
    return said + (t(lang, "signed.migration") if f.get("signed_off_origin") == "migration" else "")


def evidence_state_text(f: dict, lang: str) -> str:
    """What stands behind a finding, as a report says it."""
    state = f.get("evidence_state") or "none"
    return t(lang, f"evidence.{state if state in ('recorded', 'described') else 'none'}")


def held_tag(f: dict, lang: str) -> str:
    """The mark of a finding that holds its report back from release, or
    ``""``."""
    why = f.get("awaiting") or ""
    return t(lang, f"tag.awaiting.{why}") if why in ("sign_off", "evidence") else ""


def held_count(stats: dict) -> int:
    return int(stats.get("awaiting_sign_off") or 0) + int(stats.get("no_evidence") or 0)


def method_text(dataset: dict, lang: str) -> str:
    """How the assessment was carried out, in a paragraph. "Non-destructive"
    is said only of a report none of whose scans carried the destructive
    authorization."""
    destructive = (dataset.get("coverage") or {}).get("destructive")
    text = t(lang, "method.text_destructive" if destructive else "method.text")
    coverage = dataset.get("coverage") or {}
    text += t(lang, "method.scope")
    if coverage.get("engines_used"):
        text += t(lang, "method.scope_engines", engines=", ".join(coverage["engines_used"]))
    if coverage.get("scheduled_scans"):
        text += t(lang, "method.scheduled", n=coverage["scheduled_scans"])
    sent_as = coverage.get("impact_sent") or {}
    if sent_as:
        text += t(
            lang,
            "method.impact",
            parts=", ".join(t(lang, f"impact.{name}", n=f"{n:,}") for name, n in sent_as.items()),
        )
    reported, person = coverage.get("findings_reported"), coverage.get("findings_person", 0)
    if reported:
        key = (
            "method.findings_all"
            if person >= reported
            else "method.findings_some"
            if person
            else "method.findings_none"
        )
        text += t(lang, key, n=reported, person=person)
    if coverage.get("model_proposals"):
        text += t(lang, "method.model_proposals", n=coverage["model_proposals"])
    if any(m.get("rounds") for m in dataset.get("methodology") or []):
        text += t(lang, "method.rounds")
    if coverage.get("engagement_rounds"):
        text += t(lang, "method.engagement", n=coverage["engagement_rounds"])
    if coverage.get("director_decisions"):
        text += t(lang, "method.director", n=coverage["director_decisions"])
    if coverage.get("model_steps"):
        text += t(
            lang, "method.composer", steps=coverage["model_steps"], n=coverage["model_requests"]
        )
    if coverage.get("design_rules"):
        # What the application's own design states, and how it stood
        # (app/design/rules.py): written from the rule ledger, not by hand.
        text += t(
            lang,
            "method.design",
            n=coverage["design_rules"],
            tested=coverage.get("design_tested", 0),
            held=coverage.get("design_held", 0),
            broken=coverage.get("design_broken", 0),
        )
        not_held = coverage.get("design_not_held") or []
        if not_held:
            listed = "; ".join(
                t(
                    lang,
                    "method.design_rule",
                    number=rule.get("number"),
                    says=str(rule.get("says", ""))[:200],
                    where=f" ({rule['section']})" if rule.get("section") else "",
                )
                for rule in not_held
            )
            text += t(lang, "method.design_not_held", rules=listed)
        rest = coverage.get("design_not_tested", 0)
        person = coverage.get("design_for_person", 0)
        if rest or person:
            text += t(lang, "method.design_rest", n=rest, person=person)
    if coverage.get("places_known"):
        # What was not looked at is said from the scans' own ledgers
        # (app/scanning/ledger.py), not written by hand.
        text += t(
            lang, "method.places", known=coverage["places_known"], tested=coverage["places_tested"]
        )
        if coverage.get("places_not_tested"):
            text += t(lang, "method.places_not", n=coverage["places_not_tested"])
    return text


def coverage_text(lang: str) -> str:
    """What the coverage section says of itself, naming the guide and the
    list by the versions the catalogue was written from
    (app/methodology.py)."""
    from app import methodology

    return t(
        lang,
        "mth.text",
        wstg=methodology.frameworks()[methodology.WSTG],
        api=methodology.frameworks()[methodology.API_TOP10],
    )


def round_line(lang: str, entry: dict, when: str) -> str:
    """One round of a pentest, as the coverage appendix says it. ``when`` is
    its date as the document writes dates."""
    ran = ", ".join(
        t(lang, f"fam.{key}") if f"fam.{key}" in _STRINGS else key.replace("_", " ")
        for key in entry.get("families") or []
    )
    line = t(
        lang,
        "mth.round",
        n=entry.get("round") or "—",
        date=when or "—",
        families=ran or "—",
        who=entry.get("approved_by") or "—",
    )
    return line + (t(lang, "mth.round_destructive") if entry.get("destructive") else "")


def sev_label(lang: str, severity: str) -> str:
    return t(lang, f"sev.{severity}")


def status_label(lang: str, status: str) -> str:
    return t(lang, f"st.{status}")


def retest_rows(lang: str, retests: list[dict], when) -> list[dict]:
    """A finding's retests on record, as a report's table says them: one
    entry a retest with ``when``, ``how``, ``by``, ``round``, ``outcome`` and
    ``note``. ``when`` writes a moment as the document writes dates."""
    rows = []
    for r in retests or []:
        outcome = t(lang, f"retest.outcome.{r.get('outcome') or 'pending'}")
        before, after = r.get("status_before") or "", r.get("status_after") or ""
        if before and after and before != after:
            outcome += ". " + t(
                lang,
                "retest.status",
                before=status_label(lang, before),
                after=status_label(lang, after),
            )
        rows.append(
            {
                "when": when(r.get("finished_at") or r.get("started_at")),
                "how": t(lang, f"retest.kind.{r.get('kind')}"),
                "by": r.get("by") or "—",
                "round": r.get("round") or "—",
                "outcome": outcome,
                "note": str(r.get("note") or ""),
            }
        )
    return rows


def confirmed_count(stats: dict) -> int:
    """How many findings are findings: all but the false positives."""
    return int(stats.get("confirmed", stats["total"] - stats.get("false_positive", 0)))


def closure_summary(
    lang: str, stats: dict, acceptances: list[dict] | None = None, firm: str = ""
) -> str:
    """The closure letter's account of the findings, in which every confirmed
    finding is in exactly one figure: remediated, risk-accepted, or still open.
    False positives are not findings and are not counted; what the latest scan
    did not see is said separately, because it was neither fixed nor verified.

    ``acceptances`` (reporting/firm.py) names who accepted the accepted risks
    and in what capacity; ``firm`` is whose the accepting accounts are."""
    from app.reporting.firm_text import acceptance_text

    confirmed = confirmed_count(stats)
    still_open = stats.get("open", 0)
    parts = [
        t(
            lang,
            "closure.body2",
            total=confirmed,
            resolved=stats["resolved"],
            accepted=stats["risk_accepted"],
        ),
    ]
    who = acceptance_text(lang, acceptances, firm)
    if who:
        parts.append(who)
    parts.append(
        t(lang, "closure.open_some", open=still_open)
        if still_open
        else t(lang, "closure.open_none")
    )
    if stats.get("not_observed"):
        parts.append(t(lang, "closure.not_observed", n=stats["not_observed"]))
    if stats.get("leads"):
        parts.append(t(lang, "closure.leads", n=stats["leads"]))
    parts.append(t(lang, "closure.no_more"))
    return " ".join(parts)


def top10_tested(row: dict, lang: str) -> tuple[str, str]:
    """How far a category of the Top 10 was tested, as a row of the report's
    table says it: the state in words, and where the cases that bear on it
    stand ("" where no case does). A case left for a person counts as not
    tested until a person records testing it."""
    cases = row.get("cases") or {}
    state = t(lang, f"top10.testing.{row.get('testing') or 'no_case'}")
    if not cases.get("total"):
        return state, ""
    untested = cases["total"] - cases["tested"] - cases["partly"]
    counted = t(
        lang,
        "top10.cases",
        tested=cases["tested"],
        partly=cases["partly"],
        untested=untested,
    )
    return state, counted
