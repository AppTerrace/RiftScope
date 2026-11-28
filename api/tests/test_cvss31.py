"""CVSS 3.1 base scoring (app/cvss31.py): the specification's equations and
its rounding, held to the scores FIRST publishes for its example vectors and,
for every combination of base metrics there is, to the ``cvss`` library."""

from __future__ import annotations

import itertools

import pytest
from cvss import CVSS3

from app import cvss31
from app.enums import Severity

# FIRST, "Common Vulnerability Scoring System v3.1: Examples"
# (first.org/cvss/v3.1/examples, read on 28 November 2026): the vulnerability,
# the base metrics of its table there, and the base score the document gives.
PUBLISHED = [
    ("CVE-2013-0375 MySQL stored SQL injection", "AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
    ("CVE-2014-3566 SSLv3 POODLE", "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
    ("CVE-2012-1516 VMware guest-to-host escape", "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ("CVE-2009-0783 Apache Tomcat XML parser", "AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L", 4.2),
    ("CVE-2012-0384 Cisco IOS command execution", "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),
    ("CVE-2015-1098 Apple iWork", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("CVE-2014-0160 OpenSSL Heartbleed", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVE-2014-6271 GNU Bash Shellshock", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVE-2008-1447 DNS Kaminsky bug", "AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8),
    ("CVE-2014-2005 Sophos login screen bypass", "AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),
    ("CVE-2010-0467 Joomla directory traversal", "AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8),
    ("CVE-2012-1342 Cisco access control bypass", "AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N", 5.8),
    ("CVE-2013-6014 Juniper proxy ARP", "AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H", 9.3),
    ("CVE-2019-7551", "AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", 9.0),
    ("CVE-2009-0658 Adobe Acrobat buffer overflow", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("CVE-2011-1265 Microsoft Windows Bluetooth", "AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("CVE-2014-2019 Apple iOS control bypass", "AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", 4.6),
    ("CVE-2015-0970 SearchBlox request forgery", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
    ("CVE-2014-0224 OpenSSL CCS injection", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", 7.4),
    ("CVE-2012-5376 Google Chrome sandbox bypass", "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6),
    ("CVE-2016-1645", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
    ("CVE-2016-0128 SAMR and LSA man in the middle", "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N", 6.8),
    ("CVE-2016-2118 Badlock", "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.5),
    ("CVE-2017-5942", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVE-2018-18913", "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("CVE-2016-5558", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", 8.6),
    ("CVE-2016-5729", "AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 8.2),
    ("CVE-2015-2890", "AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:H/A:H", 6.0),
    ("CVE-2018-3652", "AV:P/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 7.6),
]


@pytest.mark.parametrize(("name", "metrics", "published"), PUBLISHED, ids=[p[0] for p in PUBLISHED])
def test_published_example_vectors_score_what_first_publishes(name, metrics, published) -> None:
    assert len(PUBLISHED) >= 10
    assert cvss31.base_score(f"CVSS:3.1/{metrics}") == published


def test_every_base_vector_scores_what_the_reference_library_scores() -> None:
    """All 2,592 combinations of the eight base metrics. The specification's
    rounding is where implementations differ; this holds every one of them."""
    names = [name for name, _ in cvss31.METRICS]
    checked = 0
    for values in itertools.product(*(vals for _, vals in cvss31.METRICS)):
        vector = "CVSS:3.1/" + "/".join(f"{n}:{v}" for n, v in zip(names, values, strict=True))
        assert cvss31.base_score(vector) == float(CVSS3(vector).base_score), vector
        checked += 1
    assert checked == 2592


def test_rounding_is_the_specifications_not_a_plain_ceiling() -> None:
    # Appendix A: a value floating point holds a hair above a tenth is that
    # tenth, not the next one.
    assert cvss31.roundup(4.000000000000001) == 4.0
    assert cvss31.roundup(4.02) == 4.1
    assert cvss31.roundup(4.0) == 4.0
    assert cvss31.roundup(0.0) == 0.0
    # No impact scores nothing, however easy the attack.
    assert cvss31.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N") == 0.0


def test_a_vector_is_put_in_the_specifications_order() -> None:
    shuffled = "CVSS:3.1/A:N/I:L/C:L/S:C/UI:R/PR:N/AC:L/AV:N"
    assert cvss31.canonical(shuffled) == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    assert cvss31.base_score(shuffled) == 6.1


@pytest.mark.parametrize(
    ("vector", "says"),
    [
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "starts with CVSS:3.1/"),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "starts with CVSS:3.1/"),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "starts with"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "Missing A"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:H", "A is given twice"),
        ("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV cannot be X"),
        ("CVSS:3.1/av:n/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "not a base metric"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/", "not a base metric"),
        # A temporal metric describes one moment: the base score is what is kept.
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F", "not a base metric"),
        ("", "starts with"),
    ],
)
def test_what_is_not_a_base_vector_is_refused_and_says_why(vector, says) -> None:
    with pytest.raises(cvss31.InvalidVector) as e:
        cvss31.base_score(vector)
    assert says in str(e.value)


def test_a_score_has_the_band_the_specification_gives_it() -> None:
    assert cvss31.severity(0.0) is Severity.INFO
    assert cvss31.severity(0.1) is Severity.LOW
    assert cvss31.severity(3.9) is Severity.LOW
    assert cvss31.severity(4.0) is Severity.MEDIUM
    assert cvss31.severity(6.9) is Severity.MEDIUM
    assert cvss31.severity(7.0) is Severity.HIGH
    assert cvss31.severity(8.9) is Severity.HIGH
    assert cvss31.severity(9.0) is Severity.CRITICAL
