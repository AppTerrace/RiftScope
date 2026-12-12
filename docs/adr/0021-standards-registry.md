# 0021. Standards are versioned data files found by a loader; what is ours is a file of its own

- Status: accepted (roadmap package P1-2); written as the package is built, one part per commit
- Date: 2026-12-11
- Matrix rows: F1a, F1b (TR3, TR4, TR5, CWE-1, ATK-1, D7a, D7b, D7c, D4d and M-PTES as their parts land)

## Context

The owner's second goal is that when a standard changes, data and configuration are updated and not the engine. Row F1a of the gap matrix said how far that was from true:

- Three lists (the OWASP Top 10 of 2021 and 2025, the API Security Top 10 of 2023) were JSON files, read through a map of three file names written in `app/top10.py`. A fourth list would have been a change to that module, to `app/mappings.py`, and to the schema that names the editions a project can count by.
- What turns a list into an answer was Python: which of two categories a weakness is read as, how the 2021 list is carried on in 2025, the API list where its pages leave it open, the names in Bahasa Indonesia.
- A file said where and when it was read, and not which standard or version it was. The file's name said that.
- The controls of every framework, and the weakness classes that lead to them, were literals in `app/compliance.py`.

No clause of a standard decides this design. It is the owner's requirement (workstream F).

## Decision

### Part 1: the loader and the Top 10 lists

1. **A standard is a JSON file under `app/standards`, and it says of itself what it is**: `id` (the same for every version of one standard), `version` (as its publisher writes it), `kind` (how it is read), `standard` (its title), `source` and `retrieved`. `app/standards_registry.py` reads the directory. No file name is written in code.
2. **A file that does not say these things stops the loader**, and so does a second file of one id and version. The application does not start on a table it could only half read: that would file findings wrongly without a word.
3. **What reads a kind asks for every version there is.** `top10.editions()` is every installed version of `owasp_top10`, oldest first. A finding is filed under each: by its weakness where the list names it, otherwise by what the category of the edition before continues as. A project can count by any installed edition (`ProjectUpdateIn.owasp_top10` is checked against the registry, no longer against two written values). A mapping row, a report's table and its manifest follow, because all three already carried the standard and version as data (decision record 0014).
4. **What is ours is one more file, with a version of its own**: `riftscope_top10_choices.json`, kind `crosswalk`. It holds, each with its reason: which edition a finding stores (2021); which a new project counts by (2025); the one weakness two categories of 2021 name; how 2021 is carried on in 2025; the eleven weaknesses of the API list whose entry is our choice, and the two left out; the category names in Bahasa Indonesia, with which are OWASP's translation and which are ours. A change to a choice is a change of that file and its version, and a report's manifest can name it.
5. **A list that says itself what it continues is taken at its word.** A list file may carry `continues` (the edition it follows, and each of that edition's categories as one of its own). Ours is read only where the list has none. OWASP's files for 2021 and 2025 have none, so the table for 2025 stays in our file, marked as our reading of OWASP's introduction.
6. **The vendored lists are unchanged apart from the three lines that name them.** Their digests change with those lines, and a report generated from now on carries the new digest. Reports already stored keep the digest of the file they were generated from.
7. **A directory can be added to the ones read** (`standards_registry.also_read`). The tests use it; standards delivered as signed packages (roadmap P2-4) will.

### Part 2: the frameworks, their controls and the weakness classes

1. **Each framework is a file of kind `controls`**: `pci_dss` 4.0.1, `iso_27001` 2022, `owasp_asvs` 4.0.3, `owasp_asvs_5` 5.0.0, `owasp_masvs` 2.1, `ojk_bank`, `bi_payment`, `uu_pdp` and `bssn_spbe`. A file carries the name a report prints (in English and in Bahasa Indonesia), the short name, where and when it was read, a note saying **what it was checked against** (for PCI DSS and ISO/IEC 27001: published reproductions, not the standard's own text), the kind of target it is written for (`any`, `web`, `mobile`), the instruments a regulator's rules are cited from, the provisions under which a periodic test is due, and each control's identifier with a title in both languages. The ids are the keys findings and projects already store, which is why ASVS 4.0.3 and 5.0.0 are two ids: the two versions number their chapters differently and a project is held to either.
2. **The weakness classes are one more file of ours**, `riftscope_weakness_classes.json`: for each of the 53 classes, its CWEs, the CWEs that mean it on a mobile app, and per framework the controls it bears on, with the note or basis the Python comments carried (for BSSN, the procedure of Pasal 27 each class was placed by). It also holds the order of the frameworks, what a project that chose nothing and a new project are held to, the most controls one finding carries, the controls every vulnerability bears on, the class each Top 10:2021 category falls back to, and the six controls left for a person to choose, each with why.
3. **The classes say which version of each framework they were written for** (`written_for`), and that version is the one read. A newer version of a framework installed beside the old one therefore changes no mapping. The classes written for it are a new version of the classes file. Mapping a weakness to a control is a judgement, and a new control set has not had it until someone writes it down.
4. **A framework that is added as a file** stands after those the classes order. A project can be held to it and a person can map a finding to its controls at once. Nothing of it is proposed for a weakness until the classes name its controls.
5. **A report's list of standards names the file and digest of each framework**, as it did for the Top 10 lists, and names our two files (the Top 10 choices and the weakness classes) wherever a mapping that rests on them is in the report, with a line saying they are this product's own and no publisher's table. A report does not name the product (the white-label rule), so the files' titles do not either.
6. `app/compliance.py` and `app/reporting/compliance_text.py` keep their functions and hold no table. The names other modules used (`FRAMEWORKS`, `CONTROLS`, `TOPICS` and the rest) are worked out from the files when asked for.

### Part 3: the CWE list

What the list itself says about using an identifier, quoted from the CWE List Version 5.0 XML (`cwec_v5.0.xml`, dated 28 October 2026):

- CWE-613: "This entry has been deprecated because it was insufficiently clear. Consider CWE-1462 and its descendants." Its mapping note: "Prohibited. This CWE has been deprecated."
- CWE-16 (Configuration), a grouping: "Prohibited. This entry is a Grouping. Using groupings for mapping has been discouraged since 2019. They are informal organizational groupings of weaknesses that can help CWE users with data aggregation, navigation, and browsing. However, they are not weaknesses in themselves".

1. **The list is a file of kind `catalogue`**, `cwe_5.0.json`, written by a script from MITRE's own XML: for each of the 984 weaknesses its name, level of abstraction, status and MITRE's usage note (Allowed, Allowed-with-Review, Discouraged, Prohibited), with MITRE's reason where the note is anything but Allowed and the description of a deprecated entry; for each of the 431 groupings and 62 views its name and status. It carries the digest of the archive it was written from, MITRE's copyright line and the licence text, as the CWE terms of use ask of any copy. `app/cwe.py` reads the newest version installed and names no version.
2. **A weakness a person types is read against the list.** Refused, with the list's own reason: text that is no identifier, an identifier the list does not hold, a deprecated one, a grouping, a view, and a weakness the list prohibits for classifying a vulnerability. Accepted: Allowed, Allowed-with-Review and Discouraged (the list's advice, not its refusal). This holds where a finding is written by hand, where it is edited, where an agent writes a draft, and where a manager sets the weakness of a header rule or an APK rule. The value is stored one way ("CWE-79").
3. **What an engine or another tool filed is kept as filed.** A scanner's result is not rewritten. The finding carries what the list says of its identifier (`cwe_listed` on the API; a tip beside the identifier in the web application), and a value that was already on a finding or a rule is not refused when a form sends it back unchanged.
4. **A report names the list**: version, the file and its digest, the day it was read, how many findings carry an identifier, how many carry one the list does not hold, and how many carry one the list does not allow for classifying. "CWE-0", this product's way of writing "no weakness class", is in neither count.
5. **What is ours is `riftscope_cwe_choices.json`**: that "CWE-0" stands for no class, the 42 shorter names a report prints (a name of ours where we wrote one, the list's own otherwise; the Python literal moved here unchanged), and the identifiers this product's own checks still file although the list no longer allows them.
6. **One such identifier is on record: CWE-613.** Seven places in the session and token checks file under it. A finding is recognised from one scan to the next by its address, parameter and weakness identifier, so filing these checks under the entries of CWE-1462's family now would open every such finding anew and lose its history. They move when a check has an identifier and a version of its own (roadmap P1-1, which needs migration M9). Until then such a finding is shown as deprecated in CWE 5.0 and counted so in a report. A test holds the record to the code: an identifier the list does not allow that a check files and the record does not name fails it, and so does a record no check files any more.

### Part 4: ATT&CK techniques

What MITRE's own text says, quoted from the Enterprise collection v20.1 (`enterprise-attack-20.1.json`, modified 5 November 2026):

- T1190, Exploit Public-Facing Application: "The weakness in the system can be a software bug, a temporary glitch, or a misconfiguration. Exploited applications are often websites/web servers, but can also include databases (like SQL), standard services (like SMB or SSH), network device administration and management protocols (like SNMP and Smart Install), and any other system with Internet-accessible open sockets."
- T1189, Drive-by Compromise: "Built-in web application interfaces that allow user-controllable content are leveraged for the insertion of malicious scripts or iFrames (e.g., cross-site scripting)".

MITRE publishes no table from a CWE to a technique. So:

1. **ATT&CK is a file of kind `techniques`**, `mitre_attack_20.1.json`, written by a script from MITRE's STIX collection: the 15 tactics and the 706 techniques and sub-techniques of the Enterprise domain that are neither revoked nor deprecated, by identifier and name, with MITRE's copyright line and licence text and the digest of the collection.
2. **The table from weakness to technique is ours**, `riftscope_attack_crosswalk.json`: for each of the 53 weakness classes, the techniques an adversary uses with a weakness of that class, one or two sentences of reason, and the sentence of the technique's own description the reason rests on. The script that wrote the file checked every quoted sentence against MITRE's collection. Forty classes have a technique, thirty techniques are used. Thirteen classes have none, and each says why (no technique of the Enterprise domain describes a forged cross-site request; a missing header is not something an adversary does; the Mobile domain is not installed; and so on).
3. **A mapping says what an adversary could do with the weakness that was found, not that anyone did.** The report's list of standards and the tip in the web application both say so.
4. **A technique is a mapping row like a Top 10 category** (decision record 0014): issued when the finding is filed, with the ATT&CK version, origin `ours` and what it rests on (`class:<key>`); moved only when the finding's weakness changes or a person asks for today's tables; on a finding never issued, worked out when shown and marked computed. A finding may have several techniques of one version. A known vulnerability in a component is mapped by that class as well. A finding on a mobile app gets none. The controls a person approves do not touch these rows.
5. **The crosswalk names the ATT&CK version it was written for, and that version is the one read.** A newer ATT&CK installed beside it moves nothing. A second version of the crosswalk, written for the newer ATT&CK, moves a finding when it is filed again, and the audit log says from which technique to which.
6. **A report prints a finding's techniques** in its detail (both formats) and names ATT&CK and the crosswalk among its standards, each with file and digest.

### Part 5: NIST CSF 2.0

What the publication says of itself (NIST CSWP 29, February 26, 2024, https://doi.org/10.6028/NIST.CSWP.29): the Core is "a taxonomy of high-level cybersecurity outcomes", in six Functions, 22 Categories and 106 Subcategories. A Subcategory states an outcome for an organization, for instance ID.RA-01: "Vulnerabilities in assets are identified, validated, and recorded", PR.AA-03: "Users, services, and hardware are authenticated", PR.PS-06: "Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle". NIST publishes no table from a weakness to a Subcategory. So:

1. **The CSF is a framework file like the nine before it**, `nist_csf_2.0.json`, written by a script from NIST's own PDF (the file carries its digest). It holds the whole Core as NIST states it (`core`, `categories`, `functions`) and, as `controls`, the thirteen Subcategories a finding can be mapped to. A test holds each of those to the Core word for word. The Bahasa Indonesia text of the thirteen is this product's translation and the file says so.
2. **The placing of a weakness class under a Subcategory is ours**: version 2 of the weakness classes, which adds the CSF to every class and changes nothing else. **It is a second file** (`riftscope_weakness_classes_2.json`), and version 1 stays installed as the file it was: the ATT&CK crosswalk names version 1 as what it was written for, and a report made before names that file's digest. From this part on a file of ours that shipped is not edited; a new version is a new file, and the newest is the one read. A test takes the CSF out of version 2 again and holds the rest to version 1. A class stands under the outcome a finding of that class bears on, by the Subcategory's own statement. Where the Core has no Subcategory for the matter (sessions, key management, personal data, random values) the class says so and says why it stands where it does. Any vulnerability no class names bears on ID.RA-01.
3. **It is not among what a project is held to unasked.** A project chooses it (`compliance_frameworks`); then the proposals, the catalogue a model is given, the finding's mapping rows (with version 2.0) and the report follow, by the code that was there.
4. **A finding bears on an outcome; it does not show whether the organization achieves it.** The file's note says so. The CSF sets no duty to test, so the report's list of provisions a test is due under names none of it.
5. **The snapshot is compared for the frameworks it was written with.** The comparison therefore also says that adding a framework moved no answer for the others.

### Part 6: links to the testing guide name its version

The methodology cites the OWASP Web Security Testing Guide v4.2. The advice a finding is given linked the guide through `/latest/`, which is the edition in development: its cases are renumbered and renamed as it is written, and one of the pages linked had already been renamed. The links now go to `/v42/`. Each of the twenty pages the advice names was fetched at that address on 12 December 2026 and answered; `tests/test_wstg_links.py` holds the list, so a page that is added has to be looked up and added there. One case has no page in v4.2 (testing for OAuth weaknesses, which the guide gained later; the v4.2 address answers 404): it is linked in the edition in development, through a constant that says so, and a test holds that nothing else is. One resolution guide carried such a link too, and the guides are stored rows that the seed only adds to: at start the seed now replaces that one address where a stored guide still holds it exactly, and leaves everything else of the guide, edited or not, as it is.

### What the tables answered before, they answer now

`tests/fixtures/standards_snapshot.json` was written from the Python literals before any was moved: for every weakness any list or class names (310 of them) and every category a finding may store, the categories it is shown with and how each was arrived at; every category's name and label in both languages; the controls proposed per weakness, per framework; the catalogue a model is given. `tests/test_standards_registry.py` builds the same document from the data files and compares. Before part 2 the snapshot was extended, from the literals, with every control's title in Bahasa Indonesia, each framework's name in Bahasa, the controls left for a person to choose and the frameworks written for the web only.

The data files of part 2 were written by a script from the literals themselves, not by hand. The comments that carried a reason were carried into the files as `note` and `basis`.

## What this does not do (so far)

- **Nobody who holds PCI DSS or ISO/IEC 27001 has read those two files against the standards.** That was so of the literals and is now written in each file's note. The owner's licensed copies are still needed (roadmap, section 3).
- **The testing guide (WSTG v4.2) is still a Python catalogue** (`app/methodology.py`). That is a next part.
- **The ATT&CK crosswalk is by class of weakness, not by check.** A check that shows more than its weakness class says (a default password that was used to sign in, say) is mapped no more precisely. That is P1-1. Nobody outside has reviewed the crosswalk.
- **A finding filed before this part has no technique on record** until it is seen by a scan again or a person asks for today's tables (`POST /api/projects/{id}/mappings/reissue`). The drift listing shows every such finding as one that would move.
- **The crosswalk assumes a system reached from outside.** On an internal network the act T1190 names is T1210; the file says so and the mapping does not yet follow the target's place.
- **Only the Enterprise domain is installed.** Mobile and ICS are not.
- **The CSF mapping is by class of weakness and is our reading.** Nobody outside has reviewed it, and NIST's Implementation Examples and Informative References were not read for it: only the Core's own statements. A mapping reaches a finding through a proposal a person approves, as for every framework.
- **The engagement is not mapped to the CSF.** That a test was done bears on ID.IM-02 ("Improvements are identified from security tests and exercises, including those done in coordination with suppliers and relevant third parties"); the product maps findings, and an engagement-level mapping comes with PCI DSS 11.4 (row D7a).
- **The Bahasa Indonesia text of the CSF Subcategories is our translation.** No published translation was used.
- **The OAuth case is linked in the edition in development**, because v4.2 has no such page; that address may move.
- **The checks' own weaknesses are still literals in the checks.** Part 3 reads them against the list; it does not move them to data. That is P1-1.
- **The OWASP lists cite groupings and deprecated entries** (CWE-16, CWE-264, CWE-613 and others), because they were written against earlier versions of the CWE list. They are kept as published: a finding another tool filed under one of them is still placed in its Top 10 category.
- **Findings already stored are not re-read.** One a person typed before this part keeps what was typed, shown with what the list says of it.
- **A framework file's `source` is the publisher's page for the standard, not a file that was fetched.** Only the Top 10 lists, the ASVS 5.0.0 requirement list and the BSSN regulation are kept as fetched, with the digest of what was fetched.
- **The web application still offers two editions by name.** The project settings page lists 2021 and 2025; an edition that was added can be set through the API and is shown on findings and reports, and is not yet offered in that menu.
- **A finding still stores one category, that of 2021.** A later edition is worked out from the weakness and stored as a mapping row. Which edition is stored is now a line of data, and changing it would also need the stored values rewritten, which is a migration nobody has asked for.
- **Nothing delivers a standards file to an installation yet** other than a new release. P2-4.
- **A crosswalk is not checked by anyone outside.** The choices file says what each choice rests on; it is still our reading.

## Evidence

- `api/app/standards_registry.py`, `api/app/top10.py`, `api/app/mappings.py`, `api/app/standards/riftscope_top10_choices.json`.
- `api/app/compliance.py`, `api/app/reporting/compliance_text.py`, the ten framework files and `api/app/standards/riftscope_weakness_classes.json`.
- Part 2 in `api/tests/test_standards_registry.py`: the classes name only controls the framework files hold, and every control has a title in both languages; a made-up framework added as a file is chosen for a project, mapped to by a person, stored with its version, named in a report's list of standards with its file and digest, and proposed for nothing; a made-up newer PCI DSS beside 4.0.1 moves no proposal until a second version of the classes file is written for it, and then every proposal follows.
- Part 5: `api/app/standards/nist_csf_2.0.json`, `api/app/standards/riftscope_weakness_classes_2.json`, `api/tests/test_nist_csf.py`, `api/tests/standards_snapshot.py`.
- Part 4: `api/app/attack.py`, `api/app/standards/mitre_attack_20.1.json`, `api/app/standards/riftscope_attack_crosswalk.json`, `api/app/mappings.py`, `api/tests/test_attack.py`, `web/src/features/findings/FiledUnder.tsx`.
- Part 3: `api/app/cwe.py`, `api/app/standards/cwe_5.0.json`, `api/app/standards/riftscope_cwe_choices.json`, `api/tests/test_cwe.py`, `web/src/features/findings/CweListed.tsx`.
- `api/tests/test_standards_registry.py`: the snapshot; every file of the directory is read and says what it is; nine kinds of bad file each stop the loader and leave nothing behind; a made-up Top 10 of 2029, added as a file in a temporary directory, files a finding by weakness and by what it continues, is stored as a mapping row, shown, counted by in a report's table and named in the manifest with its file and digest; with the directory taken away the row stays on record and the installed lists are shown.
- Part 6: `api/app/reporting/mitigation.py` (`_WSTG`, `_WSTG_IN_DEVELOPMENT`), `api/tests/test_wstg_links.py`.
