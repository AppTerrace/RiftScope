"""FIRST's published CVSS examples, every one of them, against the code that
scores a finding.

Three implementations put a CVSS number on a finding:

- ``app/scanning/cvss4.py`` scores the CVSS v4.0 vector a finding is rated by;
- ``app/cvss31.py`` scores a CVSS v3.1 rating a person gives;
- ``app/scanning/normalize.py`` (``cvss_score``) scores whatever vector an
  engine or an imported file gives, by the version the vector declares.

The tables below are FIRST's own examples, copied by a script from the two
documents as they stood on 12 December 2026:

- "Common Vulnerability Scoring System v4.0: Examples", document version 1.9,
  https://www.first.org/cvss/v4.0/examples: every vector the document pairs
  with a score, 4.0 and 3.1, with the heading of the example and of the
  column it stands in ("v4.0 Base", "v4.0 Base+Threat+Environmental", …);
- "Common Vulnerability Scoring System v3.1: Examples",
  https://www.first.org/cvss/v3-1/examples: every example's "CVSS v3.1 Base
  Score". That document gives each example as a table of metrics and values,
  not as a vector string: the vector here is those values in the
  specification's order.

Neither document prints a severity. The severity in a row is the rating the
specification gives the published score: "All CVSS scores regardless of
nomenclature can be mapped to the qualitative ratings defined in Table 22",
None 0.0, Low 0.1 - 3.9, Medium 4.0 - 6.9, High 7.0 - 8.9, Critical 9.0 -
10.0 (CVSS v4.0 specification, version 1.2, "Qualitative Severity Rating
Scale", https://www.first.org/cvss/v4.0/specification-document; the v3.1
specification's section 5, Table 14, has the same bands). RiftScope's word
for None is "info".

A published number is never changed here to suit the code. Where the code
does not give it, the row stays as published and is listed under
``NOT_REPRODUCED`` with what the code gives and why.
"""

from __future__ import annotations

import pytest

from app import cvss31
from app.enums import Severity
from app.scanning import cvss4
from app.scanning.normalize import cvss_score, severity_band

# (example, vector, published base score, the specification's rating of it)
V31_EXAMPLES = [
    (
        "MySQL Stored SQL Injection (CVE-2013-0375)",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
        6.4,
        "medium",
    ),
    (
        "SSLv3 POODLE Vulnerability (CVE-2014-3566)",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        3.1,
        "low",
    ),
    (
        "VMware Guest to Host Escape Vulnerability (CVE-2012-1516)",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        9.9,
        "critical",
    ),
    (
        "Apache Tomcat XML Parser Vulnerability (CVE-2009-0783)",
        "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L",
        4.2,
        "medium",
    ),
    (
        "Cisco IOS Arbitrary Command Execution Vulnerability (CVE-2012-0384)",
        "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        7.2,
        "high",
    ),
    (
        "Apple iWork Denial of Service Vulnerability (CVE-2015-1098)",
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        7.8,
        "high",
    ),
    (
        "OpenSSL Heartbleed Vulnerability (CVE-2014-0160)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        7.5,
        "high",
    ),
    (
        "GNU Bourne-Again Shell (Bash) 'Shellshock' Vulnerability (CVE-2014-6271)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        9.8,
        "critical",
    ),
    (
        "DNS Kaminsky Bug (CVE-2008-1447)",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N",
        6.8,
        "medium",
    ),
    (
        "Sophos Login Screen Bypass Vulnerability (CVE-2014-2005)",
        "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        6.8,
        "medium",
    ),
    (
        "Joomla Directory Traversal Vulnerability (CVE-2010-0467)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
        5.8,
        "medium",
    ),
    (
        "Cisco Access Control Bypass Vulnerability (CVE-2012-1342)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N",
        5.8,
        "medium",
    ),
    (
        "Juniper Proxy ARP Denial of Service Vulnerability (CVE-2013-6014)",
        "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H",
        9.3,
        "critical",
    ),
    (
        "Cantemo Portal Stored Cross-site Scripting Vulnerability (CVE-2019-7551)",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H",
        9.0,
        "critical",
    ),
    (
        "Adobe Acrobat Buffer Overflow Vulnerability (CVE-2009-0658)",
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        7.8,
        "high",
    ),
    (
        "Microsoft Windows Bluetooth Remote Code Execution Vulnerability (CVE-2011-1265)",
        "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        8.8,
        "high",
    ),
    (
        "Apple iOS Security Control Bypass Vulnerability (CVE-2014-2019)",
        "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        4.6,
        "medium",
    ),
    (
        "SearchBlox Cross-Site Request Forgery Vulnerability (CVE-2015-0970)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        8.8,
        "high",
    ),
    (
        "SSL/TLS MITM Vulnerability (CVE-2014-0224)",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        7.4,
        "high",
    ),
    (
        "Google Chrome Sandbox Bypass vulnerability (CVE-2012-5376)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
        9.6,
        "critical",
    ),
    (
        "Google Chrome PDFium JPEG 2000 Remote Code Execution Vulnerability (CVE-2016-1645)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        8.8,
        "high",
    ),
    (
        'SAMR/LSAD Privilege Escalation via Protocol Downgrade ("Badlock") (CVE-2016-0128)',
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
        6.8,
        "medium",
    ),
    (
        'SAMR/LSAD Privilege Escalation via Protocol Downgrade ("Badlock") (CVE-2016-2118)',
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
        7.5,
        "high",
    ),
    (
        "WordPress Mail Plugin Reflected Cross-site Scripting Vulnerability (CVE-2017-5942)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        6.1,
        "medium",
    ),
    (
        "Opera DLL search order hijacking (CVE-2018-18913)",
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        7.8,
        "high",
    ),
    (
        "Remote Code Execution in Oracle Outside in Technology (CVE-2016-5558)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
        8.6,
        "high",
    ),
    (
        "Lenovo ThnkPwn Exploit (CVE-2016-5729)",
        "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H",
        8.2,
        "high",
    ),
    (
        "Failure to Lock Flash on Resume from sleep (CVE-2015-2890)",
        "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H",
        6.0,
        "medium",
    ),
    (
        "Intel DCI Issue (CVE-2018-3652)",
        "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        7.6,
        "high",
    ),
    (
        "Scripting Engine Memory Corruption Vulnerability (CVE-2019-0884), Internet Explorer 11",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
        7.5,
        "high",
    ),
    (
        "Scripting Engine Memory Corruption Vulnerability (CVE-2019-0884), Edge",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        4.2,
        "medium",
    ),
]

# (example, column, vector, published score, the specification's rating of it)
V40_EXAMPLES = [
    (
        "CVE-2022-41741",
        "v4.0 Base",
        "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        7.3,
        "high",
    ),
    (
        "CVE-2020-3549",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        7.7,
        "high",
    ),
    (
        "CVE-2020-3549",
        "v4.0 Base + Threat",
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U",
        5.2,
        "medium",
    ),
    (
        "CVE-2023-3089",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N",
        8.3,
        "high",
    ),
    (
        "CVE-2023-3089",
        "v4.0 Base + Environmental",
        (
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N/CR:H/IR:L/AR:L"
            "/MAV:N/MAC:H/MVC:H/MVI:L/MVA:L"
        ),
        8.1,
        "high",
    ),
    (
        "CVE-2021-44714",
        "v4.0 Base",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        4.6,
        "medium",
    ),
    (
        "CVE-2022-21830",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        5.1,
        "medium",
    ),
    (
        "CVE-2022-22186",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        6.9,
        "medium",
    ),
    (
        "CVE-2023-21989",
        "v4.0 Base",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:H/SI:N/SA:N",
        5.9,
        "medium",
    ),
    (
        "CVE-2020-3947",
        "v4.0 Base",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        9.4,
        "critical",
    ),
    (
        "CVE-2023-48228",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:H/SI:H/SA:H",
        9.3,
        "critical",
    ),
    (
        "CVE-2023-30560",
        "v4.0 Base",
        "CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:H/SA:N/S:P/V:D",
        8.3,
        "high",
    ),
    (
        "CVE-2026-96656",
        "v4.0 Base+Threat",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A",
        8.6,
        "high",
    ),
    (
        "OpenSSL Heartbleed Vulnerability (CVE-2014-0160)",
        "v4.0 Base + Threat",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:A",
        8.7,
        "high",
    ),
    (
        'Apache log4j JNDI Command Execution "log4shell" Vulnerability (CVE-2021-44228)',
        "v4.0 Base + Threat",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A",
        9.3,
        "critical",
    ),
    (
        'Apache log4j JNDI Command Execution "log4shell" Vulnerability (CVE-2021-44228)',
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        8.2,
        "high",
    ),
    (
        'Apache log4j JNDI Command Execution "log4shell" Vulnerability (CVE-2021-44228)',
        "v4.0 Base+Threat+Environmental",
        (
            "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P/MAC:L/MAT:N"
            "/MVC:N/MVI:N/MVA:L"
        ),
        5.5,
        "medium",
    ),
    (
        "GNU Bourne-Again Shell (Bash) 'Shellshock' Vulnerability (CVE-2014-6271)",
        "v4.0 Base + Threat",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A",
        9.3,
        "critical",
    ),
    (
        "Juniper Proxy ARP Denial of Service Vulnerability (CVE-2013-6014)",
        "v4.0 Base",
        "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:H/SI:N/SA:H",
        6.4,
        "medium",
    ),
    (
        "Lenovo ThnkPwn Exploit (CVE-2016-5729)",
        "v4.0 Base + Threat",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/R:I",
        8.4,
        "high",
    ),
    (
        "Failure to Lock Flash on Resume from sleep (CVE-2015-2890)",
        "v4.0 Base + Threat",
        "CVSS:4.0/AV:L/AC:L/AT:P/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/R:I",
        7.1,
        "high",
    ),
    (
        "Intel DCI Issue (CVE-2018-3652)",
        "v4.0 Base",
        "CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        7.0,
        "high",
    ),
    (
        "regreSSHion - CVE-2024-6387",
        "v4.0 Base+Threat",
        "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P",
        8.2,
        "high",
    ),
    (
        "regreSSHion - CVE-2024-6387",
        "v4.0 Base+Threat+Environmental",
        (
            "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P/MAC:L/MAT:N"
            "/MVC:N/MVI:N/MVA:L"
        ),
        5.5,
        "medium",
    ),
    (
        "SQL Injection - CVE-2023-30545",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        7.1,
        "high",
    ),
    (
        "On-path Attacker - CVE-2021-23846",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        8.2,
        "high",
    ),
    (
        "Denial of Service - CVE-2023-22394",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L",
        8.7,
        "high",
    ),
    (
        "Denial of Service - CVE-2023-22394",
        "v4.0 Base + Threat",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L/E:U",
        6.6,
        "medium",
    ),
    (
        "Denial of Service - CVE-2023-22394",
        "v4.0 Base + Threat + Environmental",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L/E:U/MVA:H/MSA:N",
        6.6,
        "medium",
    ),
    (
        "Cross-Site Scripting (Reflected) - CVE-2022-24682",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        5.1,
        "medium",
    ),
    (
        "Cross-Site Scripting (Reflected) - CVE-2022-24682",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
        5.1,
        "medium",
    ),
    (
        "Cross-Site Scripting (Stored) - CVE-2020-0926",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
        5.1,
        "medium",
    ),
    (
        "Cross-Site Scripting Expanded Impact - CVE-2024-55228",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:H/VI:H/VA:H/SC:L/SI:L/SA:N",
        8.5,
        "high",
    ),
    (
        "Cross-Site Request Forgery - CVE-2023-5602",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
        5.1,
        "medium",
    ),
    (
        "Privilege Escalation (Unprivileged) CVE-2022-20759",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        7.7,
        "high",
    ),
    (
        "Privilege Escalation (Highly Privileged) CVE-2021-34724",
        "v4.0 Base",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
        8.3,
        "high",
    ),
    (
        "Privilege Escalation (Highly Privileged) CVE-2021-34724",
        "v4.0 Base + Threat",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/E:U",
        5.6,
        "medium",
    ),
    (
        "Remote Code Execution (CVE-2023-28311)",
        "v4.0 Base",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        8.5,
        "high",
    ),
    (
        "Remote Code Execution (CVE-2023-28311)",
        "v4.0 Base + Threat + Environmental",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/MUI:A",
        5.7,
        "medium",
    ),
    (
        "Arbitrary Code Execution CVE-2022-22965",
        "v4.0 Base + Threat",
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A",
        9.2,
        "critical",
    ),
    (
        "Physical Access (CVE-2022-20826)",
        "v4.0 Base",
        "CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        5.4,
        "medium",
    ),
    (
        "Information Disclosure - CVE-2022-21500",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        8.7,
        "high",
    ),
    (
        "Information Disclosure - CVE-2021-32570",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        6.9,
        "medium",
    ),
    (
        "Command Injection (CVE-2022-26134)",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        9.3,
        "critical",
    ),
    (
        "ACL Bypass (CVE-2023-20245)",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N",
        6.9,
        "medium",
    ),
    (
        "ACL Bypass (CVE-2023-20245)",
        "v4.0 BTE",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N/E:U/CR:L/IR:L/AR:L",
        2.7,
        "low",
    ),
    (
        "ACL Bypass (CVE-2023-20245)",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:L/SI:N/SA:H",
        7.8,
        "high",
    ),
    (
        "Server-Side Request Forgery (SSRF) (CVE-2024-1233)",
        "v4.0",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:L/SI:L/SA:L",
        6.9,
        "medium",
    ),
    (
        "Server-Side Request Forgery (SSRF) (CVE-2024-1233)",
        "v4.0",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:L/SI:L/SA:L/MSI:N/MSA:N",
        6.9,
        "medium",
    ),
    (
        "Industrial Control Systems (ICS) (CVE-2023-28728)",
        "v4.0",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/S:P",
        8.5,
        "high",
    ),
    (
        "Operational Technology (OT) (CVE-2022-47379)",
        "v4.0",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/S:P/AU:Y/V:C/RE:L",
        9.4,
        "critical",
    ),
    (
        "Operational Technology (OT) (CVE-2022-47379)",
        "B+E v4.0",
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P/CR:L/IR:H/AR:L"
            "/MAV:L/MAC:H/MAT:N/MPR:N/MUI:N/MVC:N/MVI:H/MVA:L/MSC:N/MSI:S/MSA:L"
        ),
        7.0,
        "high",
    ),
    (
        "Operational Technology (OT) (CVE-2022-47379)",
        "B+E v4.0",
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:A/MAC:H/MAT:N"
            "/MPR:L/MUI:N/MVC:L/MVI:H/MVA:H/MSC:L/MSI:S/MSA:S/CR:L/IR:H/AR:H/E:P"
        ),
        7.4,
        "high",
    ),
    (
        "Operational Technology (OT) (CVE-2022-47379)",
        "B+E v4.0",
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/MAV:N/MAC:H/MAT:N"
            "/MPR:L/MUI:N/MVC:H/MVI:H/MVA:H/MSC:H/MSI:S/MSA:H/CR:M/IR:H/AR:M/E:P"
        ),
        8.7,
        "high",
    ),
    (
        "IOT - Healthcare (CVE-2020-10627)",
        "v4.0 Base",
        "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/S:P",
        8.6,
        "high",
    ),
    (
        "IOT - Healthcare (CVE-2020-10627)",
        "v4.0 Base + Environmental",
        "CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/MSI:S/S:P",
        9.7,
        "critical",
    ),
    (
        "Value Density (CVE-2020-28196)",
        "v4.0 Base Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/V:C",
        8.7,
        "high",
    ),
    (
        "Management System (CVE-2023-20048)",
        "v4.0 Base Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:H",
        6.4,
        "medium",
    ),
    (
        "Management System (CVE-2023-20048)",
        "v4.0 BTE Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:H/E:U/MAV:A/R:U/V:C",
        2.4,
        "low",
    ),
    (
        "Ephemeral Build Systems (CVE-2024-23897)",
        "v4.0 Base Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        10.0,
        "critical",
    ),
    (
        "Ephemeral Build Systems (CVE-2024-23897)",
        "v4.0 BTE Base",
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A/CR:H/IR:H/AR:H"
            "/MAV:L/MAT:P"
        ),
        8.9,
        "high",
    ),
    (
        "Linux Kernel (CVE-2026-31431)",
        "v4.0 Base Base",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        8.5,
        "high",
    ),
    (
        "Linux Kernel (CVE-2026-31431)",
        "v4.0 BTE Base",
        ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/MVC:N/MVI:N/MVA:N"),
        0.0,
        "info",
    ),
    (
        "Windows Kerberos DoS (CVE-2026-42903)",
        "v4.0 Base Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
        7.1,
        "high",
    ),
    (
        "Distributed Compute (CVE-2026-77810)",
        "v4.0 Base",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        9.4,
        "critical",
    ),
]

# The 3.1 vectors the v4.0 document prints beside its 4.0 ones:
# (example, column, vector, published score, the specification's rating of it)
V31_IN_V40_DOCUMENT = [
    (
        "CVE-2022-41741",
        "v3.1",
        "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
        7.0,
        "high",
    ),
    (
        "CVE-2020-3549",
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        8.1,
        "high",
    ),
    (
        "CVE-2023-3089",
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        7.5,
        "high",
    ),
    (
        "CVE-2021-44714",
        "v3.1",
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        3.3,
        "low",
    ),
    (
        "CVE-2022-21830",
        "V3.1",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        6.1,
        "medium",
    ),
    (
        "CVE-2022-22186",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
        7.2,
        "high",
    ),
    (
        "CVE-2023-21989",
        "v3.1",
        "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N",
        6.0,
        "medium",
    ),
    (
        "CVE-2020-3947",
        "v3.1",
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        9.3,
        "critical",
    ),
    (
        "CVE-2023-48228",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        7.5,
        "high",
    ),
    (
        "CVE-2023-30560",
        "v3.1",
        "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        6.8,
        "medium",
    ),
    (
        "OpenSSL Heartbleed Vulnerability (CVE-2014-0160)",
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        7.5,
        "high",
    ),
    (
        'Apache log4j JNDI Command Execution "log4shell" Vulnerability (CVE-2021-44228)',
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        10.0,
        "critical",
    ),
    (
        "GNU Bourne-Again Shell (Bash) 'Shellshock' Vulnerability (CVE-2014-6271)",
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        9.8,
        "critical",
    ),
    (
        "Juniper Proxy ARP Denial of Service Vulnerability (CVE-2013-6014)",
        "v3.1",
        "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H",
        9.3,
        "critical",
    ),
    (
        "Lenovo ThnkPwn Exploit (CVE-2016-5729)",
        "v3.1",
        "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H",
        8.2,
        "high",
    ),
    (
        "Failure to Lock Flash on Resume from sleep (CVE-2015-2890)",
        "v3.1",
        "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H",
        6.0,
        "medium",
    ),
    (
        "Intel DCI Issue (CVE-2018-3652)",
        "v3.1",
        "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        7.6,
        "high",
    ),
    (
        "regreSSHion - CVE-2024-6387",
        "v3.1",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        8.1,
        "high",
    ),
    (
        "SQL Injection - CVE-2023-30545",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        6.5,
        "medium",
    ),
    (
        "On-path Attacker - CVE-2021-23846",
        "v3.1",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        5.9,
        "medium",
    ),
    (
        "Denial of Service - CVE-2023-22394",
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        7.5,
        "high",
    ),
    (
        "Cross-Site Scripting (Reflected) - CVE-2022-24682",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        6.1,
        "medium",
    ),
    (
        "Cross-Site Scripting (Stored) - CVE-2020-0926",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        5.4,
        "medium",
    ),
    (
        "Cross-Site Scripting Expanded Impact - CVE-2024-55228",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H",
        9.0,
        "critical",
    ),
    (
        "Cross-Site Request Forgery - CVE-2023-5602",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        4.3,
        "medium",
    ),
    (
        "Privilege Escalation (Unprivileged) CVE-2022-20759",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        8.8,
        "high",
    ),
    (
        "Privilege Escalation (Highly Privileged) CVE-2021-34724",
        "v3.1 Base",
        "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N",
        6.0,
        "medium",
    ),
    (
        "Remote Code Execution (CVE-2023-28311)",
        "v3.1",
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        7.8,
        "high",
    ),
    (
        "Arbitrary Code Execution CVE-2022-22965",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        9.8,
        "critical",
    ),
    (
        "Physical Access (CVE-2022-20826)",
        "v3.1",
        "CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        6.4,
        "medium",
    ),
    (
        "Information Disclosure - CVE-2022-21500",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        7.5,
        "high",
    ),
    (
        "Information Disclosure - CVE-2021-32570",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N",
        4.9,
        "medium",
    ),
    (
        "Command Injection (CVE-2022-26134)",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        9.8,
        "critical",
    ),
    (
        "ACL Bypass (CVE-2023-20245)",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N",
        5.8,
        "medium",
    ),
    (
        "Server-Side Request Forgery (SSRF) (CVE-2024-1233)",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
        7.3,
        "high",
    ),
    (
        "Operational Technology (OT) (CVE-2022-47379)",
        "v3.1",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        8.8,
        "high",
    ),
    (
        "IOT - Healthcare (CVE-2020-10627)",
        "v3.1 Base",
        "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        8.1,
        "high",
    ),
    (
        "Value Density (CVE-2020-28196)",
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        7.5,
        "high",
    ),
    (
        "Management System (CVE-2023-20048)",
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:H",
        9.9,
        "critical",
    ),
    (
        "Ephemeral Build Systems (CVE-2024-23897)",
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        9.8,
        "critical",
    ),
    (
        "Linux Kernel (CVE-2026-31431)",
        "v3.1 Base",
        "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        7.8,
        "high",
    ),
    (
        "Distributed Compute (CVE-2026-77810)",
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        9.9,
        "critical",
    ),
]

# Two 3.1 vectors of the v4.0 document carry temporal metrics. RiftScope
# prints a base score and computes no temporal one, so the first of them (a
# "Base + Temporal" score) is not a number this code is held to; the base
# score of each is.
# (example, column, vector, published score, the base score of the vector)
V31_WITH_TEMPORAL_METRICS = [
    (
        "OpenSSL Heartbleed Vulnerability (CVE-2014-0160)",
        "v3.1 Base + Temporal",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:F/RL:O/RC:C",
        7.0,
        7.5,
    ),
    (
        "Windows Kerberos DoS (CVE-2026-42903)",
        "v3.1 Base",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H/E:U/RL:O/RC:C",
        6.5,
        6.5,
    ),
]

# One published score the code does not give. The v4.0 document, under
# 'Apache log4j JNDI Command Execution "log4shell" Vulnerability
# (CVE-2021-44228)', "Variation 1: Immutable containers", prints 8.2 in the
# column "v4.0 Base" over a vector with no Threat metric. The specification
# scores an omitted Exploit Maturity as Attacked: "Not Defined (X) … This is
# the default value and is equivalent to Attacked (A) for the purposes of the
# calculation of the score by assuming the worst case" (Table 12), and
# "omitted metrics are considered to have the value of Not Defined (X)"
# ("Vector String"). By that rule the vector scores 9.2. The same base metrics
# with E:P score 8.2, which is what the document prints for exactly that
# vector under "regreSSHion - CVE-2024-6387", and the variation's own second
# column carries E:P. So the code follows the specification and is left as it
# is; the document's number is kept as published and reported.
# vector: (published, what the code gives)
NOT_REPRODUCED = {
    "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": (8.2, 9.2),
}


def test_the_tables_are_the_whole_of_both_documents() -> None:
    """As many rows as the documents pair a vector with a score: nobody
    drops one that does not suit."""
    assert len(V31_EXAMPLES) == 31
    assert len(V40_EXAMPLES) == 65
    assert len(V31_IN_V40_DOCUMENT) == 42 and len(V31_WITH_TEMPORAL_METRICS) == 2
    assert all(row[-3].startswith("CVSS:3.1/") for row in V31_EXAMPLES + V31_IN_V40_DOCUMENT)
    assert all(row[-3].startswith("CVSS:4.0/") for row in V40_EXAMPLES)
    for row in V31_EXAMPLES + V40_EXAMPLES + V31_IN_V40_DOCUMENT:
        # The rating written in a row is the specification's of its score.
        assert severity_band(row[-2]) == Severity(row[-1]), row


def _ids(rows: list[tuple]) -> list[str]:
    return [" | ".join(str(part) for part in row[:-3]) for row in rows]


@pytest.mark.parametrize(
    ("example", "vector", "published", "rating"), V31_EXAMPLES, ids=_ids(V31_EXAMPLES)
)
def test_the_v31_documents_examples(example, vector, published, rating) -> None:
    assert cvss31.base_score(vector) == published
    assert cvss31.severity(published) == Severity(rating)
    assert cvss_score(vector) == published


@pytest.mark.parametrize(
    ("example", "column", "vector", "published", "rating"),
    V31_IN_V40_DOCUMENT,
    ids=_ids(V31_IN_V40_DOCUMENT),
)
def test_the_v31_vectors_of_the_v40_document(example, column, vector, published, rating) -> None:
    assert cvss31.base_score(vector) == published
    assert cvss31.severity(cvss31.base_score(vector)) == Severity(rating)
    assert cvss_score(vector) == published


@pytest.mark.parametrize(
    ("example", "column", "vector", "published", "rating"),
    [
        pytest.param(
            *row,
            marks=pytest.mark.xfail(
                strict=True, reason="published score not reproduced: see NOT_REPRODUCED"
            ),
        )
        if row[2] in NOT_REPRODUCED
        else row
        for row in V40_EXAMPLES
    ],
    ids=_ids(V40_EXAMPLES),
)
def test_the_v40_documents_examples(example, column, vector, published, rating) -> None:
    assert cvss4.is_valid(vector)
    assert cvss4.score(vector) == (published, Severity(rating))
    assert cvss_score(vector) == published


def test_the_published_score_the_code_does_not_give_is_the_one_listed() -> None:
    """What the code gives for it, and the two facts the explanation above
    rests on. A change in any of them is a reason to read the document again."""
    ((vector, (published, ours)),) = NOT_REPRODUCED.items()
    (row,) = [r for r in V40_EXAMPLES if r[2] == vector]
    assert (row[3], row[1]) == (published, "v4.0 Base")
    assert cvss4.score(vector) == (ours, Severity.CRITICAL)
    # Omitted is Attacked; with E:P it is the number the document prints.
    assert cvss4.score(vector + "/E:A")[0] == ours
    assert cvss4.score(vector + "/E:P")[0] == published
    assert (
        "regreSSHion - CVE-2024-6387",
        "v4.0 Base+Threat",
        vector + "/E:P",
        published,
        "high",
    ) in V40_EXAMPLES


@pytest.mark.parametrize(
    ("example", "column", "vector", "published", "base"),
    V31_WITH_TEMPORAL_METRICS,
    ids=_ids(V31_WITH_TEMPORAL_METRICS),
)
def test_a_31_vector_with_temporal_metrics_gets_its_base_score(
    example, column, vector, published, base
) -> None:
    # An engine's or an import's vector: scored by its base metrics.
    assert cvss_score(vector) == base
    # A person's rating is base metrics only, and says so.
    with pytest.raises(cvss31.InvalidVector):
        cvss31.base_score(vector)
    assert cvss31.base_score(vector.split("/E:")[0]) == base
