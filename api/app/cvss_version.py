"""Which version of CVSS a stored vector is written in.

A finding's ``cvss_vector`` holds what the source of the finding gave: a 3.1
vector from most engines, a 3.0 one from two of them, and — from an imported
file or an old advisory — sometimes a 2.0 or a 4.0 one. The version is stored
beside the vector (``cvss_version``), so that a report labels the rating with
the version it is in and never prints a 2.0 score under "CVSS 3.x".

The version is what the vector itself declares:

- CVSS v3.1 specification, section 6 "Vector String": "The CVSS v3.1 vector
  string begins with the label “CVSS:” and a numeric representation of the
  current version, “3.1”."
  (https://www.first.org/cvss/v3-1/specification-document, read 12 December
  2026; the v4.0 specification says the same of “4.0”,
  https://www.first.org/cvss/v4.0/specification-document.)
- A version 2 vector carries no label. CVSS v2 guide, section 2.4: "The
  vector lists these metrics in a predetermined order, using the "/" (slash)
  character to separate the metrics", and its Table 13 gives the base vector
  as ``AV:[L,A,N]/AC:[H,M,L]/Au:[M,S,N]/C:[N,P,C]/I:[N,P,C]/A:[N,P,C]``
  (https://www.first.org/cvss/v2/guide, read the same day). The ``CVSS:2.0/``
  some tools put in front declares it too.

The same guide, section 1.3, is why a report prints the vector wherever it
prints the score: "the vector should always be displayed with the
vulnerability score."

Nothing here scores a vector or judges whether it is a valid one: that is
``app.scanning.normalize.cvss_score``. The same two patterns are what migration
0090 fills the column from.
"""

from __future__ import annotations

import re

# The longest value: "10.0" would fit, and no version is longer.
MAX = 8
_DECLARED = re.compile(r"^CVSS:([0-9]{1,2}\.[0-9]{1,2})/")
# The six base metrics of version 2 in the order its specification writes
# them, each with a value it has.
_V2 = re.compile(r"^AV:[LAN]/AC:[HML]/Au:[MSN]/C:[NPC]/I:[NPC]/A:[NPC]")


def declared(vector: object) -> str:
    """The CVSS version ``vector`` is written in: "3.1", "3.0", "4.0", "2.0",
    or "" for no vector and for text that declares none."""
    if not isinstance(vector, str):
        return ""
    vector = vector.strip()
    said = _DECLARED.match(vector)
    if said is not None:
        return said.group(1)
    return "2.0" if _V2.match(vector) else ""


def label(version: str) -> str:
    """How a report names a rating of ``version``: "CVSS 3.1"; plain "CVSS"
    where the version is not known."""
    return f"CVSS {version}" if version else "CVSS"
