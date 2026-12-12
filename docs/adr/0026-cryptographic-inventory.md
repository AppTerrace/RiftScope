# 0026. A report lists the public-key algorithms a target was seen to use and what NIST IR 8547 says of each; it is an inventory, kept with the scans, and rates nothing

- Status: accepted (roadmap package P2-2)
- Date: 2026-12-12
- Matrix rows: PQ1, PQ2, PQ3, PQ4, PQ5, PQ6

## Context

NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, October 2026; read from https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf on 2026-12-12, SHA-256 `3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280`), lists the quantum-vulnerable digital signature algorithms (its Table 2) and key-establishment schemes (Table 4), each row with "Deprecated after 2030" and "Disallowed after 2035", and the algorithms that replace them (Tables 3 and 5). Section 4.1.2:

> "Similar to the transition for digital signature algorithms, NIST will deprecate all quantum-vulnerable cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035."

> "Organizations may continue using these algorithms and parameter sets as they migrate to ML-KEM or other approved quantum-resistant techniques."

And section 4.1 says what the two terms mean:

> "Deprecated means that the algorithm and key length/strength may be used, but there is some security risk. The data owner must examine this risk potential and decide whether to continue to use a deprecated algorithm or key length."

> "Disallowed means that the algorithm, key length/strength, parameter set, or scheme is no longer allowed for the stated purpose."

A customer planning that migration first needs to know where such algorithms are in use. The scans already met most of them: the TLS check holds the certificates a server sends, the services check sees which ports speak SSH, the session check holds a session's tokens, and an app analysis parses the app's signing certificates. None of it was written down, and the TLS check did not ask which key-exchange group a server picks. Rows PQ1 to PQ6 of the gap matrix asked for the inventory, read against the publication's dates, with a report section.

Two constraints were set for the package: no schema migration, and no new dependency.

## Decision

### 1. The publication and the names are data (`app/standards/`, record 0021)

1. `nist_ir_8547_2026.json` carries the publication's Tables 2 to 5 row for row: each quantum-vulnerable row with its family, its cell of parameters, the classical strength it begins at and its two years; each post-quantum row with its family. It also quotes the two terms and the sentences above, with their sections. A test holds every quantum-vulnerable row to both years and the two terms to their section.
2. `riftscope_crypto_names.json` is this product's own table, with a reason for each entry: which name a protocol uses falls under which family, and which row of the publication that family has, or why it has none (DSA is not in Table 2; a shared secret, as in HS256, is not public-key cryptography; sntrup761 is not a NIST standard). It covers the TLS supported groups and the kind of key exchange of a TLS 1.2 cipher suite, the X.509 identifiers of keys and signature algorithms, the JOSE `alg` names and the SSH key-exchange and host-key names. The TLS, JOSE and SSH lists were read from the IANA registries the file names, each with the digest of the file read and the day; the post-quantum X.509 identifiers from RFC 9881, RFC 9909 and RFC 9935. A key's size is read as a classical strength by NIST SP 800-57 Part 1 Rev. 5, Table 2, and a curve's by SP 800-186, Table 1.
3. The table says which edition of the publication it was written for, and that edition is the one read. A newer edition installed beside it is read by nothing until the table is written for it. A name the table does not hold is listed as not recognised and is not judged.
4. What the tables say of a name is one of seven words: quantum-vulnerable (a row of Table 2 or 4, with its years), weaker than its table covers (a family that has a row, at a strength below where the row begins), post-quantum (Table 3 or 5), hybrid (several parts, one of them post-quantum: section 3.2.1), combined without a post-quantum part, not in the tables (with the table's reason), and not recognised. No algorithm is named in the code (`app/crypto_inventory.py`).

### 2. What each check reads

1. **TLS** (`app/scanning/tls_check.py`). From the handshake the check already makes: the key and the signature algorithm of each certificate the server sent. For a TLS 1.3 server, the group it picks, asked with two ClientHellos that name groups and carry no key share (RFC 8446, section 4.2.8), first only groups with an ML-KEM part, then only classical groups: the server's HelloRetryRequest names its group, and no handshake is completed (`ScopedHttpClient.tls_group_probe`, method `TLS-GROUPS` in the request log). For a server that speaks TLS 1.2 at most, the kind of key exchange its cipher suite names, and a note that the group was not read. One address of the host is asked: the one the check's handshake used.
2. **SSH** (`app/scanning/ssh_algorithms.py`, called once from the services check after its sweep). For each open port whose first words announce SSH, the server's `SSH_MSG_KEXINIT` (RFC 4253, section 7.1): every key-exchange method and host-key algorithm it offers. Nothing is sent by default: a server that sends its lists only after the client's identification line (OpenSSH does) is noted as waiting. An installation that sets `RS_SCAN_SSH_IDENTIFICATION` has the scanner send its identification line to such a server; the plan then says so. Each read is a request of the log (method `SSH`), through the same guard as every other connection (record 0034), at most 64 services a run.
3. **Session tokens** (`app/scanning/session_checks.py`). The `alg` of a signed token of a session the check already holds, with the account's label. The token is not kept.
4. **App signing** (`app/apk/signing.py`). The key and the signature algorithm of each signing certificate, by name and identifier, beside what the analysis already kept of it.

What a check asked and could not read is written down as such (a refusal of every group offered, a group that could not be asked, a chain not sent, an SSH service that did not send its lists or waits), so that an absence does not read as a clean answer. A probe's own account of an error stays with the scan and is not printed.

### 3. Where it is kept

With the scan, in the entry of the check that read it: `Scan.engines[<check>]["crypto"]`, as `{"entries": [...], "not_read": [...]}`. An app's signing certificates are already kept with its analysis (`ApkAnalysis.report["signing"]`). Both are JSON columns that exist, so no migration was needed. A report reads, per target, for each check the newest completed scan of the last 40 that kept an inventory (a narrower scan since, which did not run the check, says nothing of it), and the newest analysis of each app.

### 4. The report

The technical report has an appendix, "Cryptographic inventory" (H), in the PDF and the Word report and in both languages (`app/reporting/crypto_text.py`). It opens by saying that it is an inventory for planning the migration to post-quantum cryptography, not a vulnerability rating, and that nothing in it is a finding or counted in any figure of the report. It quotes the publication's rule, its two terms and its sentence on moving key establishment early, as written. Per target it gives a table (the use, the algorithm and its size, where and how it was seen, and what the publication says of it: its table, its two years or why it has none), the lines of what was asked and not read, and which scan of which check it was read from. It ends by saying what the inventory does not cover. The report's list of standards names the publication and the table of names, each with its file and digest. A report with nothing read has no such appendix.

The JSON export does not carry the inventory. A key added to the document is a new minor version of its schema (record 0022, `docs/report-export.md`), and that version has not been written; the two entries of the list of standards fit the current version and are in it.

## Consequences

- Nothing here files a finding or changes a rating. What is weak today is still reported by the checks that judge it: the TLS check's findings for an RSA key below 2048 bits or a certificate signed with SHA-1 are unchanged.
- A new edition of IR 8547, a new TLS group or a new SSH method is a change to a data file. The table of names has to be written for a new edition before the edition is read.
- An SSH server that waits for the client's line, which is most OpenSSH servers, is not read unless the installation sets `RS_SCAN_SSH_IDENTIFICATION`. The default keeps the services check's promise that it sends nothing.
- A TLS server is asked which group it picks among the groups offered; a group it would pick only among others is not seen. TLS on other ports than the target's own address, client certificates, symmetric algorithms and hash functions (section 4.1.3 of the publication) and other protocols are not covered, and the report says so.
- Considered and not chosen: a finding for each quantum-vulnerable algorithm (the publication says organizations may continue using them as they migrate, and nearly every site would carry one); a table of its own for the inventory (a migration); completing a TLS handshake for each group (more traffic for the same answer); sending the SSH identification line by default (a byte sent where the plan said none is).
