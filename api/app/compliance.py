"""Compliance frameworks, and which of their controls a weakness bears on.

A finding names a weakness (its CWE, its OWASP Top 10 category). An auditor asks
a different question: which requirement of the standard we are assessed against
does this touch? This module holds the answer as data:

- ``FRAMEWORKS`` / ``CONTROLS``: the catalog — the controls a finding can be
  mapped to. Nothing outside it is ever stored on a finding or shown in a
  report: a control number a model made up is dropped (``normalize``).
- ``TOPICS``: weakness classes, each with the CWEs it covers and the controls
  it bears on. ``suggest`` reads them; it is what the built-in proposer of the
  compliance agent answers with, and it never guesses — a weakness it does not
  know gets the two controls every vulnerability bears on, and says so.

The mapping is an aid to a person's judgement, not an assessor's opinion:
whether a requirement applies depends on scope (for PCI DSS, on whether the
system is in the cardholder data environment), which only a person knows. That
is why a mapping reaches a finding through a proposal a person approves.

Titles are our own short descriptions of the requirement, not the standard's
text (PCI DSS and ISO/IEC 27001 are copyrighted); the identifier is what an
auditor looks up.

How far the catalog was checked (November 2026): the ASVS 4.0.3 and MASVS 2.1
identifiers, section names and CWE citations against OWASP's own published
files; the PCI DSS and ISO/IEC 27001 identifiers and subjects against published
reproductions of the standards, whose official texts are not freely readable.
Before relying on it for an assessment, have someone who holds the standards
read ``CONTROLS`` against them.

Indonesian regulators' rules are in the catalog too: OJK's for commercial
banks, Bank Indonesia's for those it supervises in the payment system (with
the national open payment API standard, SNAP), and the personal data
protection law. Each was read in the regulator's own published text on 21
November 2026 (``Framework.citation`` says where), and each control is cited
by the article, section or annex it was read in — never from memory. They are
coarser than PCI DSS: most say that information must be protected, access
managed and testing done, not what a test must find. So a finding bears on a
handful of them by its weakness class, and one of them, per framework, is the
duty a periodic test serves (``Framework.testing``) — which a report names.

A project chooses which frameworks apply to it (``Project.
compliance_frameworks``): a bank is not a payment provider, and a mapping to
rules that do not bind a client is noise. Nothing changes for a project that
chose nothing: the four that were always there are the default.

The Bank Indonesia payment rules were read again on 22 November 2026. PBI
10/2025 (Pengaturan Industri Sistem Pembayaran, in force 31 March 2026) keeps
PBI 23/6/PBI/2021 and PBI 23/7/PBI/2021 in force as far as they do not conflict
with it (its Ps. 184), and revokes neither. Its implementing rule, PADG 32/2025,
states the duty for a payment service provider anew (Ps. 169) — without the
"once a year" of the 2021 article, and with the test report due at Bank
Indonesia (Ps. 206) — and revokes the 2021 rules' own implementing rule, PADG
24/7/PADG/2022 (Ps. 239). So a provider's duty is cited under both, and an
infrastructure operator's under PBI 23/7 alone: PADG 32/2025 has no article of
that kind for one. Whether the two differ enough to "conflict" is a lawyer's
question. PBI 10/2025 also renames the classes of provider the 2021 articles
are written for (systemic, critical, general) to "PSP utama" and the rest (its
Ps. 176). PADG 29/2026 amends PADG 24/2024 in its reporting articles and leaves
Ps. 29 as it was.

None of this is legal advice. Two changes are already dated: POJK 34/2025
(rural banks) from mid-December 2026, and PP 33/2026 implementing the personal
data protection law from 16 January 2027 — neither is mapped.

Titles in Bahasa Indonesia are in ``app/reporting/compliance_text.py``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Framework:
    key: str
    label: str  # as a report names it, with the version it was read from
    short: str  # in a badge or a table cell
    # Applies to findings on a mobile app only (and then stands in for ASVS).
    mobile: bool = False
    # For a regulator's rules: the instruments the controls are cited from —
    # number, year, subject — and where each was read.
    citation: tuple[tuple[str, str], ...] = ()
    # The controls under which a periodic security test is due: what a report
    # of such a test says it serves. None for a standard that sets no such
    # duty in what is catalogued here.
    testing: tuple[str, ...] = ()


PCI, ISO, ASVS, MASVS = "pci_dss", "iso_27001", "owasp_asvs", "owasp_masvs"
OJK, BI, PDP = "ojk_bank", "bi_payment", "uu_pdp"

# What a project is held to that chose nothing: the four standards the
# catalog has always carried.
DEFAULT_FRAMEWORKS: tuple[str, ...] = (PCI, ISO, ASVS, MASVS)

_OJK = "https://ojk.go.id/id/regulasi/Documents/Pages"
_BI = "https://www.bi.go.id/id/publikasi/peraturan/Documents"

FRAMEWORKS: dict[str, Framework] = {
    PCI: Framework(PCI, "PCI DSS v4.0.1", "PCI DSS"),
    ISO: Framework(ISO, "ISO/IEC 27001:2022 Annex A", "ISO 27001"),
    ASVS: Framework(ASVS, "OWASP ASVS 4.0.3", "ASVS"),
    MASVS: Framework(MASVS, "OWASP MASVS 2.1", "MASVS", mobile=True),
    OJK: Framework(
        OJK,
        "OJK — commercial banks (POJK 11/POJK.03/2022, SEOJK 29/SEOJK.03/2022, POJK 21/2023)",
        "OJK",
        citation=(
            (
                "POJK 11/POJK.03/2022 — Penyelenggaraan Teknologi Informasi oleh Bank Umum",
                f"{_OJK}/Penyelenggaraan-Teknologi-Informasi-Oleh-Bank-Umum/"
                "POJK%2011%20-%2003%20-%202022.pdf",
            ),
            (
                "SEOJK 29/SEOJK.03/2022 — Ketahanan dan Keamanan Siber bagi Bank Umum",
                "https://www.ojk.go.id/id/regulasi/Documents/Pages/"
                "Ketahanan-dan-Keamanan-Siber-Bagi-Bank-Umum/SEOJK%2029%20SEOJK.03%202022.pdf",
            ),
            (
                "POJK 21/2023 — Layanan Digital oleh Bank Umum",
                f"{_OJK}/Layanan-Digital-oleh-Bank-Umum/"
                "POJK%2021%20Tahun%202023.%20Layanan%20Digital%20oleh%20Bank%20Umum.pdf",
            ),
            (
                "PADK OJK 1/2026 — Penyelenggaraan Teknologi Informasi oleh Bank Umum "
                "(Format 3.2.14: the shape of a vulnerability-test result a bank reports)",
                f"{_OJK}/PADK-1-Tahun-2026-Penyelenggaraan-Teknologi-Informasi-oleh-Bank-Umum/"
                "PADK%201%20Tahun%202026%20Penyelenggaraan%20Teknologi%20Informasi%20oleh"
                "%20Bank%20Umum.pdf",
            ),
        ),
        testing=("POJK 11/2022 Ps. 24", "SEOJK 29/2022 VII"),
    ),
    BI: Framework(
        BI,
        "Bank Indonesia — payment system (PBI 2/2024, PADG 24/2024, PBI 23/6/PBI/2021, "
        "PBI 23/7/PBI/2021, PADG 32/2025, SNAP v1.0.2)",
        "BI",
        citation=(
            (
                "PBI 2/2024 — Keamanan Sistem Informasi dan Ketahanan Siber",
                f"{_BI}/PBI_022024.pdf",
            ),
            (
                "PADG 24/2024 — Keamanan Sistem Informasi dan Ketahanan Siber "
                "(amended by PADG 29/2026, which leaves the articles cited here as they were)",
                f"{_BI}/PADG_242024.pdf",
            ),
            (
                "PBI 23/6/PBI/2021 — Penyedia Jasa Pembayaran (in force as far as not in "
                "conflict with PBI 10/2025)",
                f"{_BI}/PBI_230621.pdf",
            ),
            (
                "PBI 23/7/PBI/2021 — Penyelenggara Infrastruktur Sistem Pembayaran (in force "
                "as far as not in conflict with PBI 10/2025)",
                f"{_BI}/PBI_230721.pdf",
            ),
            (
                "PADG 32/2025 — Pengaturan Industri Sistem Pembayaran (implements PBI 10/2025; "
                "in force 31 March 2026)",
                f"{_BI}/PADG-322025.pdf",
            ),
            (
                "SNAP — Standar Nasional Open API Pembayaran, Standar Teknis dan Keamanan "
                "v1.0.2 (ASPI, September 2024)",
                "https://apidevportal.aspi-indonesia.or.id/docs/standar-teknis-keamanan",
            ),
        ),
        testing=(
            "PADG 24/2024 Ps. 29",
            "PBI 23/6/2021 Ps. 71",
            "PBI 23/7/2021 Ps. 88",
            "PADG 32/2025 Ps. 169(1)",
        ),
    ),
    PDP: Framework(
        PDP,
        "UU 27/2022 — Pelindungan Data Pribadi",
        "UU PDP",
        citation=(
            (
                "Undang-Undang Nomor 27 Tahun 2022 tentang Pelindungan Data Pribadi",
                "https://jdih.komdigi.go.id/produk_hukum/view/id/832/t/"
                "undangundang+nomor+27+tahun+2022",
            ),
        ),
    ),
}

CONTROLS: dict[str, dict[str, str]] = {
    PCI: {
        "2.2.2": "Vendor default accounts have their default password changed, or are removed "
        "or disabled",
        "2.2.4": "Only necessary services, protocols and functions are enabled",
        "2.2.6": "System security parameters are configured to prevent misuse",
        "4.2.1": "Strong cryptography and valid certificates protect PAN sent over open, public "
        "networks",
        "6.2.4": "Bespoke and custom software is engineered to prevent common attacks "
        "(injection, attacks on data structures, cryptography misuse, business-logic abuse, "
        "access-control and authentication bypass)",
        "6.3.1": "Security vulnerabilities are identified and ranked by risk",
        "6.3.2": "An inventory of bespoke, custom and third-party software components is kept",
        "6.3.3": "Known vulnerabilities are removed by installing security patches and updates",
        "6.4.3": "Scripts loaded by payment pages are authorized and integrity-checked",
        "7.3.1": "An access control system restricts access by need to know",
        "8.2.8": "An idle session requires re-authentication after 15 minutes",
        "8.3.1": "All user access is authenticated with at least one factor",
        "8.3.2": "Authentication factors are unreadable in transit and in storage",
        "8.3.4": "Repeated invalid authentication attempts lock the account",
        "8.3.6": "Passwords meet the minimum length and complexity",
        "8.6.2": "Passwords of application and system accounts that allow interactive login "
        "are not hard-coded in scripts, configuration or source code",
        "10.2.1": "Audit logs are enabled and active for all system components",
    },
    ISO: {
        "A.5.15": "Access control",
        "A.5.17": "Authentication information",
        "A.5.34": "Privacy and protection of PII",
        "A.8.3": "Information access restriction",
        "A.8.4": "Access to source code",
        "A.8.5": "Secure authentication",
        "A.8.8": "Management of technical vulnerabilities",
        "A.8.9": "Configuration management",
        "A.8.12": "Data leakage prevention",
        "A.8.15": "Logging",
        "A.8.20": "Networks security",
        "A.8.24": "Use of cryptography",
        "A.8.26": "Application security requirements",
        "A.8.28": "Secure coding",
    },
    ASVS: {
        "V2": "Authentication",
        "V2.1": "Password security",
        "V2.2": "General authenticator security",
        "V2.4": "Credential storage",
        "V2.10": "Service authentication",
        "V3.2": "Session binding",
        "V3.3": "Session termination",
        "V3.4": "Cookie-based session management",
        "V3.5": "Token-based session management",
        "V4.1": "General access control design",
        "V4.2": "Operation level access control",
        "V4.3": "Other access control considerations",
        "V5.1": "Input validation",
        "V5.2": "Sanitization and sandboxing",
        "V5.3": "Output encoding and injection prevention",
        "V5.4": "Memory, string and unmanaged code",
        "V5.5": "Deserialization prevention",
        "V6.2": "Algorithms",
        "V6.3": "Random values",
        "V6.4": "Secret management",
        "V7.1": "Log content",
        "V7.2": "Log processing",
        "V7.4": "Error handling",
        "V8.1": "General data protection",
        "V8.2": "Client-side data protection",
        "V8.3": "Sensitive private data",
        "V9.1": "Client communication security",
        "V9.2": "Server communication security",
        "V10.3": "Application integrity",
        "V11.1": "Business logic security",
        "V12.2": "File integrity",
        "V12.3": "File execution",
        "V12.5": "File download",
        "V12.6": "SSRF protection",
        "V14.1": "Build and deploy",
        "V14.2": "Dependency",
        "V14.3": "Unintended security disclosure",
        "V14.4": "HTTP security headers",
        "V14.5": "HTTP request header validation",
    },
    MASVS: {
        "MASVS-STORAGE-1": "The app securely stores sensitive data",
        "MASVS-STORAGE-2": "The app prevents leakage of sensitive data",
        "MASVS-CRYPTO-1": "The app uses current, strong cryptography as best practice directs",
        "MASVS-CRYPTO-2": "The app manages keys according to best practice",
        "MASVS-AUTH-1": "The app uses secure authentication and authorization protocols",
        "MASVS-NETWORK-1": "The app secures all network traffic",
        "MASVS-PLATFORM-1": "The app uses IPC mechanisms securely",
        "MASVS-PLATFORM-2": "The app uses WebViews securely",
        "MASVS-CODE-3": "The app only uses software components without known vulnerabilities",
        "MASVS-CODE-4": "The app validates and sanitizes all untrusted inputs",
        "MASVS-RESILIENCE-4": "The app implements anti-dynamic analysis techniques",
        "MASVS-PRIVACY-1": "The app minimizes access to sensitive data and resources",
    },
    # Each identifier is where the provision was read: the instrument, then
    # the article (Ps. = Pasal), or the section of a circular.
    OJK: {
        "POJK 11/2022 Ps. 16": "Information security is carried out effectively: the "
        "confidentiality, integrity and availability of the information the bank holds, by "
        "its risk",
        "POJK 11/2022 Ps. 17": "The communication network the bank provides keeps "
        "confidentiality, integrity and availability",
        "POJK 11/2022 Ps. 21": "Cyber resilience: assets, threats and vulnerabilities are "
        "identified, assets protected, incidents detected, handled and recovered from",
        "POJK 11/2022 Ps. 24": "Cyber security is tested by vulnerability analysis "
        "periodically — a penetration test is the example its elucidation gives — and the "
        "result goes to OJK with the report on the state of the bank's IT",
        "POJK 11/2022 Ps. 44": "The principles of personal data protection are applied "
        "wherever the bank processes personal data",
        "POJK 11/2022 Ps. 54(2)": "An audit trail of all IT activity is available for "
        "supervision, enforcement, disputes, verification and testing",
        "SEOJK 29/2022 IV.3.e": "Data and information security is managed to protect its "
        "confidentiality, integrity and availability",
        "SEOJK 29/2022 IV.3.f": "Networks, hardware and software are protected",
        "SEOJK 29/2022 IV.3.g": "Access and users are managed so that nothing is done "
        "without authorization on devices, network infrastructure and system components",
        "SEOJK 29/2022 IV.3.i": "Secure coding is applied in developing systems and "
        "applications, to keep their vulnerabilities to a minimum",
        "SEOJK 29/2022 IV.3.j": "Patching is carried out well, and every component of "
        "software, network, database and operating system is kept reliable and current",
        "SEOJK 29/2022 VII": "Security testing by vulnerability analysis begins with "
        "identifying vulnerabilities and goes on to a penetration test, periodically, on the "
        "software and hardware the bank uses",
        "POJK 21/2023 Ps. 9(1)": "A financial transaction is verified with at least two "
        "authentication factors",
    },
    BI: {
        "PBI 2/2024 Ps. 30": "Monitoring includes scanning for cyber vulnerabilities, "
        "consistently and continuously",
        "PADG 24/2024 Ps. 22(a)": "Logical and physical access to application systems and "
        "IT infrastructure is managed",
        "PADG 24/2024 Ps. 22(b)": "Changes to the configuration of application systems and "
        "IT infrastructure are managed",
        "PADG 24/2024 Ps. 23(c)": "Secure coding in the development of application systems",
        "PADG 24/2024 Ps. 23(d)": "Patching with current, tested versions of software",
        "PADG 24/2024 Ps. 23(e)": "Authentication and authorization methods fit the cyber "
        "risk profile",
        "PADG 24/2024 Ps. 24": "Data and information are secured at every stage of their "
        "life — created, stored, transmitted, used, destroyed — and personal data "
        "protection law is complied with",
        "PADG 24/2024 Ps. 27(c)": "What monitoring of access finds is documented and kept "
        "as access records",
        "PADG 24/2024 Ps. 29": "Application systems, IT infrastructure and data are scanned "
        "for cyber vulnerabilities — by a penetration test or a vulnerability assessment, as "
        "the elucidation of Ps. 26 has it — and the scanning is evaluated at least yearly",
        "PBI 23/6/2021 Ps. 71": "A payment service provider has its security tested in "
        "full (a penetration test) by a registered independent external IT auditor at least "
        "once a year",
        "PBI 23/7/2021 Ps. 88": "A payment infrastructure operator has its security tested "
        "in full (a penetration test) by a registered independent external IT auditor at "
        "least once a year",
        "PADG 32/2025 Ps. 169(1)": "A payment service provider of activity bundle 1 or 2 "
        "has its information technology audited, and its security tested end to end (a "
        "penetration test), by external auditors registered with the authority or the "
        "self-regulatory organization; the report of the test goes to Bank Indonesia "
        "within ten working days of its completion (Ps. 206)",
        "SNAP 1.0.2 §2.1.10": "A payment API is reached over TLS 1.3 (the allowance for "
        "TLS 1.2 with the listed cipher suites ended on 30 June 2026)",
        "SNAP 1.0.2 §2.1.5": "An access token is asked for with a signed request "
        "(X-SIGNATURE, SHA256withRSA) and is short-lived (900 seconds for B2B)",
        "SNAP 1.0.2 §2.1.6": "Every transaction request carries a signature (X-SIGNATURE) "
        "over its method, address, access token, body and timestamp",
    },
    PDP: {
        "Ps. 35": "The controller protects and secures the personal data it processes, by "
        "technical and operational measures fitted to the risk",
        "Ps. 36": "The controller keeps personal data confidential while processing it",
        "Ps. 38": "The controller protects personal data from unlawful processing",
        "Ps. 39": "The controller prevents personal data from being accessed unlawfully, "
        "with a reliable, secure security system",
    },
}

# The most controls one finding is mapped to. A mapping that names half the
# standard says nothing.
MAX_CONTROLS = 16


@dataclass(frozen=True)
class Topic:
    """A class of weakness, and the controls a finding of that class bears on."""

    key: str
    # Completes "…, because the finding is about <why>".
    why: str
    cwes: tuple[int, ...]
    pci: tuple[str, ...] = ()
    iso: tuple[str, ...] = ()
    asvs: tuple[str, ...] = ()
    masvs: tuple[str, ...] = ()
    # CWEs that are this class on a mobile app, where the same CWE is another
    # class on the web: an app's analysis reports what it was built without
    # under CWE-693, which a web scan uses for a header a browser reads.
    mobile_cwes: tuple[int, ...] = ()

    def refs(
        self, *, mobile: bool, frameworks: tuple[str, ...] | None = None
    ) -> list[tuple[str, str]]:
        """The controls this class bears on, among ``frameworks`` (None: the
        four the catalog has always carried)."""
        chosen = DEFAULT_FRAMEWORKS if frameworks is None else frameworks
        by_framework = {
            PCI: self.pci,
            ISO: self.iso,
            # A mobile app is verified against MASVS; ASVS is written for web
            # applications and services.
            MASVS: self.masvs if mobile else (),
            ASVS: () if mobile else self.asvs,
            **REGULATORS.get(self.key, {}),
        }
        return [(f, c) for f in FRAMEWORKS if f in chosen for c in by_framework.get(f, ())]


# Each mapping below was checked against the framework: for ASVS and MASVS,
# against the CWEs the standard (or OWASP's MASWE) itself cites for the
# section; for PCI DSS, against the requirement's scope, with the web
# weaknesses of v3.2.1's 6.5.x following them into 6.2.4. Where the scanner
# reports under a CWE in a narrower sense than the CWE has, the note says so.
TOPICS: tuple[Topic, ...] = (
    Topic(
        "injection",
        "untrusted input reaching an interpreter",
        (74, 77, 78, 88, 89, 90, 91, 564, 643, 917, 943),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.3",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "code_injection",
        "untrusted input being run as code or as a template",
        (94, 95, 96, 1336),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.2", "V5.3"),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "xss",
        "untrusted input written into a page without encoding",
        (79, 80, 83, 87, 116),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.3",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "input_validation",
        "input that is accepted without validation",
        (20, 1321),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.1",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "open_redirect",
        "a redirect to a destination the caller chooses",
        (601,),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.1",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "memory_safety",
        "memory being read or written out of bounds",
        (119, 120, 125, 190, 416, 787),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.4",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "deserialization",
        "untrusted serialized data or XML being parsed unsafely",
        (502, 611, 776),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V5.5",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "ssrf",
        "the server being made to send requests of an attacker's choosing",
        (918,),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V12.6",),
    ),
    Topic(
        "path_traversal",
        "a file path built from untrusted input",
        (22, 23, 35, 36, 73, 98),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V12.3",),
        masvs=("MASVS-CODE-4",),
    ),
    Topic(
        "file_upload",
        "files of a dangerous type being accepted",
        (434,),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V12.2", "V12.5"),
    ),
    # Algorithmic complexity and missing limits: the input is valid, there is
    # just too much work in it.
    Topic(
        "resource_exhaustion",
        "a request that can exhaust the server's resources",
        (407, 770, 1333),
        pci=("6.2.4",),
        iso=("A.8.28",),
        asvs=("V11.1",),
    ),
    Topic(
        "csrf",
        "a state-changing request that another site can forge",
        (352,),
        pci=("6.2.4",),
        iso=("A.8.26", "A.8.28"),
        asvs=("V4.2",),
    ),
    Topic(
        "access_control",
        "access that is not restricted to those entitled to it",
        (266, 269, 284, 285, 425, 639, 862, 863),
        pci=("6.2.4", "7.3.1"),
        iso=("A.5.15", "A.8.3"),
        asvs=("V4.1", "V4.2"),
        masvs=("MASVS-AUTH-1",),
    ),
    Topic(
        "authentication",
        "a function reachable without proving identity",
        (287, 288, 290, 294, 304, 306),
        pci=("6.2.4", "8.3.1"),
        iso=("A.8.5",),
        asvs=("V2",),
        masvs=("MASVS-AUTH-1",),
    ),
    Topic(
        "brute_force",
        "authentication attempts that are not limited",
        (307,),
        pci=("8.3.4",),
        iso=("A.8.5",),
        asvs=("V2.2",),
        masvs=("MASVS-AUTH-1",),
    ),
    Topic(
        "password_policy",
        "weak passwords being accepted",
        (521,),
        pci=("8.3.6",),
        iso=("A.5.17",),
        asvs=("V2.1",),
    ),
    Topic(
        "default_credentials",
        "an account that still has its default credentials",
        (1392, 1393),
        pci=("2.2.2",),
        iso=("A.5.17",),
        asvs=("V2",),
    ),
    Topic(
        "hardcoded_credentials",
        "a password or secret written into code or configuration",
        (259, 798),
        pci=("8.6.2",),
        iso=("A.5.17", "A.8.28"),
        asvs=("V2.10", "V6.4"),
        masvs=("MASVS-STORAGE-1",),
    ),
    # Not PCI 8.6.2, which is about account passwords: a key in the code is a
    # misuse of cryptography.
    Topic(
        "hardcoded_key",
        "a cryptographic key written into code or configuration",
        (321,),
        pci=("6.2.4",),
        iso=("A.8.24", "A.8.28"),
        asvs=("V6.4",),
        masvs=("MASVS-STORAGE-1", "MASVS-CRYPTO-2"),
    ),
    Topic(
        "credential_storage",
        "credentials that are stored without protection",
        (256, 257, 522, 916),
        pci=("8.3.2",),
        iso=("A.5.17", "A.8.24"),
        asvs=("V2.4",),
        masvs=("MASVS-STORAGE-1",),
    ),
    Topic(
        "credential_transport",
        "credentials that are sent without protection",
        (523,),
        pci=("8.3.2",),
        iso=("A.5.17", "A.8.24"),
        asvs=("V9.1",),
        masvs=("MASVS-NETWORK-1",),
    ),
    Topic(
        "session_fixation",
        "a session identifier that survives authentication",
        (384,),
        pci=("6.2.4",),
        iso=("A.8.5",),
        asvs=("V3.2",),
    ),
    Topic(
        "session_expiry",
        "a session that does not end when it should",
        (613,),
        pci=("8.2.8",),
        iso=("A.8.5",),
        asvs=("V3.3",),
    ),
    Topic(
        "cookie_attributes",
        "a session cookie without its protective attributes",
        (614, 1004, 1275),
        pci=("6.2.4",),
        iso=("A.8.26",),
        asvs=("V3.4",),
    ),
    Topic(
        "cleartext_transport",
        "data sent without encryption",
        (319,),
        pci=("4.2.1",),
        iso=("A.8.20", "A.8.24"),
        asvs=("V9.1",),
        masvs=("MASVS-NETWORK-1",),
    ),
    # CWE-324 is a key past its expiry date in general; the TLS check reports
    # an expired certificate under it, which is what 4.2.1 asks to be valid.
    Topic(
        "certificate_validation",
        "a TLS certificate that is not valid, or not validated",
        (295, 296, 297, 298, 299, 324),
        pci=("4.2.1",),
        iso=("A.8.24",),
        asvs=("V9.1", "V9.2"),
        masvs=("MASVS-NETWORK-1",),
    ),
    Topic(
        "weak_cryptography",
        "a cryptographic algorithm, key size or protocol that is too weak",
        (310, 326, 327, 757),
        pci=("4.2.1", "6.2.4"),
        iso=("A.8.24",),
        asvs=("V6.2", "V9.1"),
        masvs=("MASVS-CRYPTO-1",),
    ),
    # A weak hash is not a matter of protecting data in transit (4.2.1).
    Topic(
        "weak_hash",
        "a hash function that is too weak for what it protects",
        (328,),
        pci=("6.2.4",),
        iso=("A.8.24",),
        asvs=("V6.2",),
        masvs=("MASVS-CRYPTO-1",),
    ),
    Topic(
        "weak_randomness",
        "values that must be unpredictable and are not",
        (330, 331, 338),
        pci=("6.2.4",),
        iso=("A.8.24",),
        asvs=("V6.3",),
        masvs=("MASVS-CRYPTO-1",),
    ),
    Topic(
        "signature_verification",
        "a signature or token whose authenticity is not properly verified",
        (345, 347),
        pci=("6.2.4",),
        iso=("A.8.24",),
        asvs=("V3.5",),
        masvs=("MASVS-CRYPTO-1",),
    ),
    Topic(
        "code_integrity",
        "code or updates taken in without checking their integrity",
        (494,),
        pci=("6.2.4",),
        iso=("A.8.24",),
        asvs=("V10.3",),
        masvs=("MASVS-CODE-4",),
    ),
    # 6.4.3 is about scripts on payment pages; its title says so.
    Topic(
        "script_integrity",
        "scripts loaded from elsewhere without an integrity check",
        (353, 829, 830),
        pci=("6.4.3",),
        iso=("A.8.26",),
        asvs=("V10.3", "V14.2"),
    ),
    Topic(
        "security_headers",
        "a browser protection the server does not switch on",
        (693, 1021),
        pci=("2.2.6",),
        iso=("A.8.9", "A.8.26"),
        asvs=("V14.4",),
    ),
    # On a mobile app CWE-693 is what the app's analyses file a missing build
    # protection under: native libraries or an executable without NX, PIE,
    # stack canaries, full RELRO or FORTIFY_SOURCE, unstripped or unsigned
    # (app/apk/mobsf.py, app/ipa/analyzer.py). The exploit mitigations are there
    # for memory corruption, so the controls are memory safety's; the MASTG
    # tests of them are filed under MASVS-CODE-4, as app/ipa/analyzer.py does.
    Topic(
        "app_hardening",
        "a protection the app's binaries are built without",
        (),
        pci=("6.2.4",),
        iso=("A.8.28",),
        masvs=("MASVS-CODE-4",),
        mobile_cwes=(693,),
    ),
    # CWE-644 is header neutralization in general; the scanner reports a
    # trusted Host header under it.
    Topic(
        "request_handling",
        "request headers, origins or methods that are trusted too far",
        (346, 644, 650, 942),
        pci=("2.2.6",),
        iso=("A.8.9", "A.8.26"),
        asvs=("V14.5",),
    ),
    Topic(
        "misconfiguration",
        "a component left in an insecure configuration",
        (2, 16, 1188),
        pci=("2.2.6",),
        iso=("A.8.9",),
        asvs=("V14.1",),
    ),
    Topic(
        "debug_features",
        "debugging or other unneeded functionality left enabled",
        (11, 215, 489),
        pci=("2.2.4",),
        iso=("A.8.9",),
        asvs=("V14.3",),
        masvs=("MASVS-RESILIENCE-4",),
    ),
    Topic(
        "error_disclosure",
        "error messages that describe the system's internals",
        (209, 210, 211, 537, 550),
        pci=("6.2.4",),
        iso=("A.8.9", "A.8.28"),
        asvs=("V7.4",),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "information_disclosure",
        "information shown to someone who should not see it",
        (200, 201, 497, 668),
        iso=("A.8.26",),
        asvs=("V14.3",),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "directory_listing",
        "directory contents that can be browsed",
        (548,),
        pci=("2.2.6",),
        iso=("A.8.9",),
        asvs=("V4.3",),
    ),
    Topic(
        "exposed_files",
        "files that should not be served, and are",
        (219, 530, 538, 552),
        pci=("2.2.6",),
        iso=("A.8.9",),
        asvs=("V12.5",),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "source_exposure",
        "source code or repository data that can be downloaded",
        (527, 540, 541, 615),
        pci=("2.2.6",),
        iso=("A.8.4", "A.8.9"),
        asvs=("V4.3", "V12.5", "V14.3"),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "sensitive_data",
        "sensitive data kept or carried where it can be read",
        (311, 312, 313, 315, 598),
        iso=("A.8.12", "A.8.24"),
        asvs=("V8.3",),
        masvs=("MASVS-STORAGE-1",),
    ),
    Topic(
        "personal_data",
        "personal data exposed to someone not entitled to it",
        (359,),
        iso=("A.5.34", "A.8.12"),
        asvs=("V8.3",),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "caching",
        "sensitive responses that a cache may keep",
        (524, 525),
        iso=("A.8.26",),
        asvs=("V8.1", "V8.2"),
    ),
    Topic(
        "log_content",
        "sensitive data written to logs",
        (532,),
        iso=("A.8.15",),
        asvs=("V7.1",),
        masvs=("MASVS-STORAGE-2",),
    ),
    Topic(
        "logging",
        "security events that are not logged",
        (223, 778),
        pci=("10.2.1",),
        iso=("A.8.15",),
        asvs=("V7.1", "V7.2"),
    ),
    Topic(
        "components",
        "a software component with known vulnerabilities",
        (937, 1035, 1104, 1395),
        pci=("6.3.2", "6.3.3"),
        iso=("A.8.8",),
        asvs=("V14.2",),
        masvs=("MASVS-CODE-3",),
    ),
    Topic(
        "business_logic",
        "a function that can be used outside its intended sequence or limits",
        (799, 837, 840, 841),
        pci=("6.2.4",),
        iso=("A.8.26",),
        asvs=("V11.1",),
    ),
    Topic(
        "ipc",
        "app components that other apps can reach",
        (925, 926, 927, 939),
        pci=("6.2.4",),
        iso=("A.8.26",),
        masvs=("MASVS-PLATFORM-1",),
    ),
    # On the web this is a method the server should not accept; in an app it
    # is most often an interface a WebView exposes to the pages it shows.
    Topic(
        "exposed_function",
        "a dangerous method or function left open to callers",
        (749,),
        pci=("6.2.4",),
        iso=("A.8.26",),
        asvs=("V14.5",),
        masvs=("MASVS-PLATFORM-2",),
    ),
    Topic(
        "excess_privilege",
        "more privileges or permissions than the function needs",
        (250,),
        iso=("A.5.15",),
        asvs=("V4.1",),
        masvs=("MASVS-PRIVACY-1",),
    ),
    Topic(
        "file_permissions",
        "files or resources created with permissions that are too open",
        (276, 732),
        iso=("A.8.3",),
        asvs=("V4.1",),
        masvs=("MASVS-STORAGE-2",),
    ),
)

# What a weakness class bears on in the Indonesian regulators' rules, by
# class and by framework. Coarser than the standards above, because the rules
# are: a flaw in how the application was written bears on the duty to code
# securely, whatever the flaw. Three provisions of the catalog are for a
# person or the agent to choose and are suggested for no class, because
# whether they apply depends on what the application is: two factors for a
# financial transaction (POJK 21/2023), and SNAP's sections, which bind a
# payment API alone. The personal data protection law is suggested only for
# a finding classed as exposing personal data.
_CODED: dict[str, tuple[str, ...]] = {
    OJK: ("SEOJK 29/2022 IV.3.i",),
    BI: ("PADG 24/2024 Ps. 23(c)",),
}
_ACCESS: dict[str, tuple[str, ...]] = {
    OJK: ("SEOJK 29/2022 IV.3.g",),
    BI: ("PADG 24/2024 Ps. 22(a)", "PADG 24/2024 Ps. 23(e)"),
}
_SIGN_IN: dict[str, tuple[str, ...]] = {
    OJK: ("SEOJK 29/2022 IV.3.g",),
    BI: ("PADG 24/2024 Ps. 23(e)",),
}
_KEPT: dict[str, tuple[str, ...]] = {
    OJK: ("POJK 11/2022 Ps. 16", "SEOJK 29/2022 IV.3.e"),
    BI: ("PADG 24/2024 Ps. 24",),
}
_KEPT_AND_CODED: dict[str, tuple[str, ...]] = {
    OJK: ("SEOJK 29/2022 IV.3.e", "SEOJK 29/2022 IV.3.i"),
    BI: ("PADG 24/2024 Ps. 23(c)", "PADG 24/2024 Ps. 24"),
}
_CARRIED: dict[str, tuple[str, ...]] = {
    OJK: ("POJK 11/2022 Ps. 17", "SEOJK 29/2022 IV.3.e"),
    BI: ("PADG 24/2024 Ps. 24",),
}
_CONFIGURED: dict[str, tuple[str, ...]] = {
    OJK: ("SEOJK 29/2022 IV.3.f",),
    BI: ("PADG 24/2024 Ps. 22(b)",),
}

REGULATORS: dict[str, dict[str, tuple[str, ...]]] = {
    **dict.fromkeys(
        (
            "injection",
            "code_injection",
            "xss",
            "input_validation",
            "open_redirect",
            "memory_safety",
            "app_hardening",
            "deserialization",
            "ssrf",
            "path_traversal",
            "file_upload",
            "resource_exhaustion",
            "csrf",
            "business_logic",
            "exposed_function",
            "ipc",
            "error_disclosure",
            "cookie_attributes",
            "script_integrity",
            "request_handling",
            "caching",
            "weak_hash",
            "weak_randomness",
            "signature_verification",
            "code_integrity",
        ),
        _CODED,
    ),
    **dict.fromkeys(("access_control", "excess_privilege", "file_permissions"), _ACCESS),
    **dict.fromkeys(
        (
            "authentication",
            "brute_force",
            "password_policy",
            "default_credentials",
            "session_fixation",
            "session_expiry",
        ),
        _SIGN_IN,
    ),
    **dict.fromkeys(("hardcoded_credentials", "hardcoded_key"), _KEPT_AND_CODED),
    **dict.fromkeys(
        (
            "credential_storage",
            "credential_transport",
            "information_disclosure",
            "sensitive_data",
            "log_content",
        ),
        _KEPT,
    ),
    **dict.fromkeys(
        ("cleartext_transport", "certificate_validation", "weak_cryptography"), _CARRIED
    ),
    **dict.fromkeys(
        (
            "security_headers",
            "misconfiguration",
            "debug_features",
            "directory_listing",
            "exposed_files",
            "source_exposure",
        ),
        _CONFIGURED,
    ),
    "personal_data": {
        OJK: ("POJK 11/2022 Ps. 44", "SEOJK 29/2022 IV.3.e"),
        BI: ("PADG 24/2024 Ps. 24",),
        PDP: ("Ps. 35", "Ps. 36", "Ps. 39"),
    },
    "logging": {OJK: ("POJK 11/2022 Ps. 54(2)",), BI: ("PADG 24/2024 Ps. 27(c)",)},
    "components": {OJK: ("SEOJK 29/2022 IV.3.j",), BI: ("PADG 24/2024 Ps. 23(d)",)},
}

# Controls the catalog holds and no weakness class leads to: for a person, or
# the agent, to choose where they apply — because that depends on what the
# application is, which a weakness class does not say.
BY_CHOICE: frozenset[tuple[str, str]] = frozenset(
    {
        (OJK, "POJK 21/2023 Ps. 9(1)"),  # a financial transaction
        (BI, "SNAP 1.0.2 §2.1.10"),  # a payment API
        (BI, "SNAP 1.0.2 §2.1.5"),
        (BI, "SNAP 1.0.2 §2.1.6"),
        (PDP, "Ps. 38"),  # processing, not access
    }
)

_BY_KEY = {topic.key: topic for topic in TOPICS}
_BY_CWE: dict[int, Topic] = {cwe: topic for topic in TOPICS for cwe in topic.cwes}
_BY_MOBILE_CWE: dict[int, Topic] = {cwe: topic for topic in TOPICS for cwe in topic.mobile_cwes}

# Where the CWE is not one we know, the OWASP Top 10:2021 category still says
# what kind of weakness it is. (Only the 2021 list: the numbers mean other
# things in other years.)
_BY_OWASP: dict[str, str] = {
    "A01": "access_control",
    "A02": "weak_cryptography",
    "A03": "injection",
    "A04": "business_logic",
    "A05": "misconfiguration",
    "A06": "components",
    "A07": "authentication",
    "A08": "code_integrity",
    "A09": "logging",
    "A10": "ssrf",
}

# What any vulnerability bears on, whatever its kind: it has to be ranked and
# dealt with. Used alone when nothing more specific is known.
_BASELINE: tuple[tuple[str, str], ...] = (
    (PCI, "6.3.1"),
    (ISO, "A.8.8"),
    (OJK, "POJK 11/2022 Ps. 21"),
    (BI, "PBI 2/2024 Ps. 30"),
)
_BASELINE_WHY = "every identified vulnerability has to be ranked and treated"

_CWE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_OWASP = re.compile(r"\b(A\d{2})(?::(\d{4}))?\b", re.IGNORECASE)
_OWASP_YEAR = "2021"


def known(framework: object, control: object) -> bool:
    return (
        isinstance(framework, str)
        and isinstance(control, str)
        and control in CONTROLS.get(framework, {})
    )


def position(ref: tuple[str, str]) -> tuple[int, int]:
    """Where a control stands in the catalog: by framework, then in the
    standard's own order. One the catalog does not hold sorts after the rest."""
    framework, control = ref
    if not known(framework, control):
        return len(FRAMEWORKS), 0
    return list(FRAMEWORKS).index(framework), list(CONTROLS[framework]).index(control)


def chosen(raw: object) -> tuple[str, ...]:
    """The frameworks a project chose, as stored — read again, and in the
    catalog's order. Nothing chosen (or nothing the catalog holds) is the
    four the catalog has always carried."""
    asked = {f for f in raw if isinstance(f, str)} if isinstance(raw, (list, tuple)) else set()
    kept = tuple(f for f in FRAMEWORKS if f in asked)
    return kept or DEFAULT_FRAMEWORKS


def normalize(
    refs: object, *, mobile: bool | None = None, frameworks: tuple[str, ...] | None = None
) -> list[dict[str, str]]:
    """The controls among ``refs`` that the catalog holds, once each, in the
    catalog's order, as ``{"framework", "control"}`` plus the ``reason`` given
    for it, if any.

    Whatever else was in ``refs`` — a control number that does not exist, a
    framework we do not carry, something that is not a reference at all — is
    left out. With ``mobile`` given, so are controls of a framework that does
    not apply to that kind of target; with ``frameworks``, those of a
    framework the project did not choose.
    """
    seen: dict[tuple[str, str], str] = {}
    for ref in refs if isinstance(refs, list) else []:
        if not isinstance(ref, dict):
            continue
        framework, control = ref.get("framework"), ref.get("control")
        if not isinstance(framework, str) or not isinstance(control, str):
            continue
        control = control.strip()
        if not known(framework, control):
            continue
        if frameworks is not None and framework not in frameworks:
            continue
        wrong_kind = framework in (ASVS, MASVS) and FRAMEWORKS[framework].mobile != mobile
        if mobile is not None and wrong_kind:
            continue
        reason = ref.get("reason")
        seen.setdefault((framework, control), reason.strip() if isinstance(reason, str) else "")
    ordered = sorted(seen, key=position)[:MAX_CONTROLS]
    return [
        {"framework": f, "control": c, **({"reason": seen[(f, c)]} if seen[(f, c)] else {})}
        for f, c in ordered
    ]


def resolve(
    refs: object, lang: str = "en", *, frameworks: tuple[str, ...] | None = None
) -> list[dict[str, str]]:
    """Stored references, with what a reader needs beside the identifier: the
    framework's name and the control's title, in ``lang``. A reference the
    catalog no longer holds is still shown, by its identifier alone. With
    ``frameworks``, only those of a framework the project chose."""
    from app.reporting import compliance_text

    out = []
    for ref in refs if isinstance(refs, list) else []:
        if not isinstance(ref, dict):
            continue
        framework, control = str(ref.get("framework", "")), str(ref.get("control", ""))
        if not framework or not control:
            continue
        if frameworks is not None and framework in FRAMEWORKS and framework not in frameworks:
            continue
        fw = FRAMEWORKS.get(framework)
        out.append(
            {
                "framework": framework,
                "framework_label": compliance_text.label(framework, lang) if fw else framework,
                "framework_short": fw.short if fw else framework,
                "control": control,
                "title": compliance_text.title(framework, control, lang),
            }
        )
    return out


def short_text(refs: object, *, frameworks: tuple[str, ...] | None = None) -> str:
    """One line for a table cell: ``PCI DSS 6.2.4 · ISO 27001 A.8.28 · ASVS V5.3``."""
    return " · ".join(_short(r) for r in resolve(refs, frameworks=frameworks))


def testing_duties(frameworks: tuple[str, ...], lang: str = "en") -> list[dict[str, str]]:
    """The provisions under which a periodic security test is due, for the
    frameworks a project chose: what a report of such a test says it serves.
    Empty where none of them sets such a duty in what is catalogued here."""
    refs = [
        {"framework": key, "control": control}
        for key in FRAMEWORKS
        if key in frameworks
        for control in FRAMEWORKS[key].testing
    ]
    return resolve(refs, lang)


def short_of(resolved: list[dict[str, str]]) -> str:
    """The same line, for references that were resolved already."""
    return " · ".join(_short(r) for r in resolved)


def cited(frameworks: tuple[str, ...], lang: str = "en") -> list[dict[str, object]]:
    """Where the regulators' rules among ``frameworks`` were read: per
    framework, its name and each instrument with its address."""
    from app.reporting import compliance_text

    return [
        {
            "framework": key,
            "label": compliance_text.label(key, lang),
            "instruments": [{"title": title, "url": url} for title, url in fw.citation],
        }
        for key, fw in FRAMEWORKS.items()
        if key in frameworks and fw.citation
    ]


def _short(ref: dict[str, str]) -> str:
    # A MASVS identifier already names its framework.
    short, control = ref["framework_short"], ref["control"]
    return control if control.startswith(short) else f"{short} {control}"


def topic_for(cwe: str, owasp_category: str, *, mobile: bool = False) -> Topic | None:
    """The weakness class a finding belongs to: by its CWE — as a mobile app
    reads it, for one — else by its OWASP Top 10 category. None when neither
    is one we know."""
    m = _CWE.search(cwe or "")
    if m and mobile and int(m.group(1)) in _BY_MOBILE_CWE:
        return _BY_MOBILE_CWE[int(m.group(1))]
    if m and int(m.group(1)) in _BY_CWE:
        return _BY_CWE[int(m.group(1))]
    m = _OWASP.search(owasp_category or "")
    # A category of another year's list is not read as this one's.
    if m and m.group(2) in (None, _OWASP_YEAR) and m.group(1).upper() in _BY_OWASP:
        return _BY_KEY[_BY_OWASP[m.group(1).upper()]]
    return None


def suggest(
    cwe: str,
    owasp_category: str,
    *,
    has_cve: bool = False,
    mobile: bool = False,
    frameworks: tuple[str, ...] | None = None,
) -> tuple[list[dict[str, str]], str]:
    """The controls a finding bears on, from its classification alone, and one
    sentence saying how that was decided.

    ``has_cve``: the finding is a known vulnerability in a component, whatever
    its weakness class — patching and the component inventory apply as well.
    """
    refs: list[dict[str, str]] = []
    topic = topic_for(cwe, owasp_category, mobile=mobile)
    if topic is not None:
        refs += [
            {"framework": f, "control": c, "reason": f"The finding is about {topic.why}."}
            for f, c in topic.refs(mobile=mobile, frameworks=frameworks)
        ]
    if has_cve and (topic is None or topic.key != "components"):
        components = _BY_KEY["components"]
        refs += [
            {"framework": f, "control": c, "reason": "It is a known vulnerability (CVE)."}
            for f, c in components.refs(mobile=mobile, frameworks=frameworks)
        ]
    if not refs:
        refs = [
            {"framework": f, "control": c, "reason": f"Applies because {_BASELINE_WHY}."}
            for f, c in _BASELINE
            if f in (DEFAULT_FRAMEWORKS if frameworks is None else frameworks)
        ]
        how = (
            "The finding's weakness class is not one the catalog maps, so only the "
            "controls that apply to any vulnerability are proposed."
        )
    elif topic is None:
        how = "Mapped from its CVE by the built-in catalog: a component with a known vulnerability."
    else:
        m = _CWE.search(cwe or "")
        by_cwe = m is not None and int(m.group(1)) in (*topic.cwes, *topic.mobile_cwes)
        basis = f"CWE-{m.group(1)}" if by_cwe and m else f"OWASP {owasp_category}"
        how = f"Mapped from {basis} by the built-in catalog."
    return normalize(refs, mobile=mobile, frameworks=frameworks), how


def catalog_text(*, mobile: bool, frameworks: tuple[str, ...] | None = None) -> str:
    """The catalog as a model is given it: one control per line, by
    framework — those the project chose, and no other."""
    lines: list[str] = []
    for key, fw in FRAMEWORKS.items():
        if key not in (DEFAULT_FRAMEWORKS if frameworks is None else frameworks):
            continue
        if key in (ASVS, MASVS) and fw.mobile != mobile:
            continue
        lines.append(f"[{key}] {fw.label}")
        lines += [f"  {control}: {title}" for control, title in CONTROLS[key].items()]
    return "\n".join(lines)
