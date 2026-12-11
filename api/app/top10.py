"""The OWASP Top 10 a finding is filed under: the list of 2021, the list of
2025, and — for an API — the API Security Top 10 of 2023.

A finding stores one category: that of the 2021 list (``A03:2021``), which
is what every check has written since the first. OWASP presents the 2025
list as its current one, and a report is read against either. So the 2025
category is not stored: it is worked out when a finding is shown, and a
finding shows both.

Where a category comes from:

- **From the weakness.** OWASP publishes, for each category of each list,
  the CWEs it maps to it. Those lists are kept here as they were fetched
  (``app/standards/owasp_top10_2021.json`` and ``…_2025.json``, each with
  where and when), and a CWE on one of them is in that category. One CWE is
  on two lists of 2021 — a hard-coded password, under cryptography and under
  authentication: it is read as authentication's, where the 2025 list puts
  it alone.
- **From the 2021 category**, for 2025, where the weakness is on no list of
  2025 (OWASP lists 249 there, of the thousand or so there are): each
  category of 2021 continues as one of 2025, by OWASP's own account of the
  new list (its introduction, read on 28 November 2026). Server-side request
  forgery is folded into broken access control; the tenth category of 2025
  is new and is reached by weakness alone.
- **For an API**, from the weakness again. The API Security Top 10 has no
  mapping of its own beyond the CWEs each page cites
  (``app/standards/owasp_api_top10_2023.json``). Those are used where one
  entry cites the weakness; where two do, or none does, the choice is ours
  (:data:`_API_OURS`) and follows where the coverage catalog
  (app/methodology.py) files it. Two numbers the tenth entry cites — CWE-20
  and CWE-200 — are left out: half of every list could claim them.

An engine that names a weakness and no category (ZAP, Nuclei) has its 2021
category filled in from the weakness when its finding is normalized
(app/scanning/normalize.py), so that it is filed as a built-in check's is.

The names in English are OWASP's. In Bahasa Indonesia the names of 2021 are
those of OWASP's own translation of that list; the 2025 list and the API
list have none, and theirs are ours.
"""

from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path
from typing import Any

Y2021, Y2025 = "2021", "2025"
EDITIONS = (Y2021, Y2025)
# What a project had before it could choose, and what a new one starts with.
LEGACY_EDITION = Y2021
NEW_PROJECT_EDITION = Y2025
API_2023 = "api_2023"

_DATA = Path(__file__).parent / "standards"
_FILES = {
    Y2021: "owasp_top10_2021.json",
    Y2025: "owasp_top10_2025.json",
    API_2023: "owasp_api_top10_2023.json",
}

# A weakness two categories of one list name: which of them it is read as.
_ONE_OF_TWO = {(Y2021, 259): "A07:2021"}

# Each category of 2021, as the 2025 list carries it on.
CONTINUES_AS = {
    "A01:2021": "A01:2025",
    "A02:2021": "A04:2025",
    "A03:2021": "A05:2025",
    "A04:2021": "A06:2025",
    "A05:2021": "A02:2025",
    "A06:2021": "A03:2025",
    "A07:2021": "A07:2025",
    "A08:2021": "A08:2025",
    "A09:2021": "A09:2025",
    "A10:2021": "A01:2025",
}

# The API list, where its pages do not settle it: a weakness two entries
# cite, and weaknesses the engine files that no entry cites.
_API_OURS = {
    285: "API5:2023",  # cited by API1 and API5; the object level has its own number (639)
    319: "API8:2023",  # cited by API8 and API10
    862: "API5:2023",
    863: "API5:2023",
    306: "API5:2023",
    # A lower account that makes an account of a higher role: the function
    # was not the caller's to call (app/scanning/function_writes.py).
    269: "API5:2023",
    287: "API2:2023",
    347: "API2:2023",
    321: "API2:2023",
    613: "API2:2023",
    1392: "API2:2023",
}
_API_LEFT_OUT = frozenset({20, 200})

_NAMES_ID = {
    # OWASP's translation of the 2021 list (the navigation of its site).
    "A01:2021": "Kerusakan Akses Kontrol",
    "A02:2021": "Kegagalan Kriptografi",
    "A03:2021": "Injeksi",
    "A04:2021": "Insecure Design",
    "A05:2021": "Kesalahan Konfigurasi Keamanan",
    "A06:2021": "Komponen yang Rentan dan Kedaluwarsa",
    "A07:2021": "Kegagalan Identifikasi dan Otentikasi",
    "A08:2021": "Kegagalan Integritas Data dan Perangkat Lunak",
    "A09:2021": "Kegagalan dalam Keamanan Logging dan Monitoring",
    "A10:2021": "Server-Side Request Forgery (SSRF)",
    # Ours.
    "A01:2025": "Kerusakan Kontrol Akses",
    "A02:2025": "Kesalahan Konfigurasi Keamanan",
    "A03:2025": "Kegagalan Rantai Pasok Perangkat Lunak",
    "A04:2025": "Kegagalan Kriptografi",
    "A05:2025": "Injeksi",
    "A06:2025": "Desain yang Tidak Aman",
    "A07:2025": "Kegagalan Autentikasi",
    "A08:2025": "Kegagalan Integritas Perangkat Lunak atau Data",
    "A09:2025": "Kegagalan Pencatatan Log dan Peringatan Keamanan",
    "A10:2025": "Kesalahan Penanganan Kondisi Tak Terduga",
    "API1:2023": "Otorisasi Tingkat Objek yang Rusak",
    "API2:2023": "Autentikasi yang Rusak",
    "API3:2023": "Otorisasi Tingkat Properti Objek yang Rusak",
    "API4:2023": "Konsumsi Sumber Daya Tanpa Batas",
    "API5:2023": "Otorisasi Tingkat Fungsi yang Rusak",
    "API6:2023": "Akses Tanpa Batas ke Alur Bisnis yang Sensitif",
    "API7:2023": "Server Side Request Forgery",
    "API8:2023": "Kesalahan Konfigurasi Keamanan",
    "API9:2023": "Pengelolaan Inventaris yang Tidak Tepat",
    "API10:2023": "Konsumsi API yang Tidak Aman",
}

_CWE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_CODE = re.compile(r"\b(A\d{2})(?::(\d{4}))?\b", re.IGNORECASE)


@cache
def document(which: str) -> dict[str, Any]:
    """One of the vendored lists, as it was fetched: with its source."""
    loaded: dict[str, Any] = json.loads((_DATA / _FILES[which]).read_text(encoding="utf-8"))
    return loaded


def categories(which: str) -> dict[str, str]:
    """The categories of one list, in its order: code → OWASP's name."""
    return {code: entry["name"] for code, entry in document(which)["categories"].items()}


@cache
def _by_cwe(which: str) -> dict[int, str]:
    cited: dict[int, list[str]] = {}
    for code, entry in document(which)["categories"].items():
        for cwe in entry["cwes"]:
            cited.setdefault(int(cwe), []).append(code)
    if which == API_2023:
        # Only what one entry alone cites is the standard's own answer.
        out = {cwe: codes[0] for cwe, codes in cited.items() if len(codes) == 1}
        out.update(_API_OURS)
        return {cwe: code for cwe, code in out.items() if cwe not in _API_LEFT_OUT}
    out = {cwe: codes[0] for cwe, codes in cited.items()}
    out.update({cwe: code for (edition, cwe), code in _ONE_OF_TWO.items() if edition == which})
    return out


def _number(cwe: str) -> int | None:
    m = _CWE.search(cwe or "")
    return int(m.group(1)) if m else None


def from_cwe(cwe: str, edition: str = Y2021) -> str:
    """The category of ``edition`` that OWASP's own list puts ``cwe`` in
    ("" where no list of that edition holds it)."""
    number = _number(cwe)
    return _by_cwe(edition).get(number, "") if number is not None else ""


def stored(owasp_category: str) -> str:
    """A stored category as its 2021 code (``A03`` and ``A03:2021`` are both
    ``A03:2021``); "" for none, and for one that names another year's list or
    another list altogether (the Mobile Top 10's ``M3``)."""
    m = _CODE.search(owasp_category or "")
    if not m or m.group(2) not in (None, Y2021):
        return ""
    code = f"{m.group(1).upper()}:{Y2021}"
    return code if code in categories(Y2021) else ""


def category(cwe: str, owasp_category: str, edition: str) -> str:
    """The category of ``edition`` a finding is filed under.

    2021: what the finding stores, else what its weakness says. 2025: what
    its weakness says, else what its 2021 category continues as."""
    kept = stored(owasp_category)
    if edition == Y2021:
        return kept or from_cwe(cwe, Y2021)
    return from_cwe(cwe, Y2025) or CONTINUES_AS.get(kept or from_cwe(cwe, Y2021), "")


# How a category was arrived at (app/mappings.py stores it with the
# category): the finding's own stored category; OWASP's list of the CWEs
# mapped to a category; the 2021 category as the 2025 list carries it on;
# our own choice for the API list; what a person wrote.
FILED, BY_CWE, CONTINUED, OURS, WRITTEN = "filed", "cwe", "continued", "ours", "person"


def derived(cwe: str, owasp_category: str, *, api: bool = False) -> dict[str, tuple[str, str, str]]:
    """The categories of :func:`shown`, each with how it was arrived at and
    from what: ``{list: (category, how, basis)}``."""
    written = (owasp_category or "").strip()
    if written and not _CODE.search(written):
        return {}
    number = _number(cwe)
    weakness = f"CWE-{number}" if number is not None else ""
    out: dict[str, tuple[str, str, str]] = {}
    kept = stored(owasp_category)
    of_2021 = kept or from_cwe(cwe, Y2021)
    if kept:
        out[Y2021] = (kept, FILED, "")
    elif of_2021:
        out[Y2021] = (of_2021, BY_CWE, weakness)
    year = _CODE.search(written)
    if year and year.group(2) == Y2025 and f"{year.group(1).upper()}:{Y2025}" in categories(Y2025):
        # A person wrote the 2025 category: it is what they wrote.
        out[Y2025] = (f"{year.group(1).upper()}:{Y2025}", WRITTEN, "")
    elif from_cwe(cwe, Y2025):
        out[Y2025] = (from_cwe(cwe, Y2025), BY_CWE, weakness)
    elif CONTINUES_AS.get(of_2021):
        out[Y2025] = (CONTINUES_AS[of_2021], CONTINUED, of_2021)
    if api and api_category(cwe):
        ours = number in _API_OURS
        out[API_2023] = (api_category(cwe), OURS if ours else BY_CWE, weakness)
    return out


def shown(cwe: str, owasp_category: str, *, api: bool = False) -> dict[str, str]:
    """The categories a finding is shown with: of 2021 and of 2025, and of
    the API list where ``api`` (its target is an API) — those there are. A
    finding filed under another list altogether (an app's, under the Mobile
    Top 10) is not read as the web lists'."""
    return {
        key: code for key, (code, _how, _basis) in derived(cwe, owasp_category, api=api).items()
    }


def api_category(cwe: str) -> str:
    """The entry of the API Security Top 10 2023 a weakness belongs to ("" for
    one that is no entry's)."""
    number = _number(cwe)
    return _by_cwe(API_2023).get(number, "") if number is not None else ""


def name(code: str, lang: str = "en") -> str:
    """A category's name: OWASP's in English, and in Bahasa Indonesia as the
    module says above ("" for a code no list holds)."""
    for which in _FILES:
        names = categories(which)
        if code in names:
            return _NAMES_ID.get(code, names[code]) if lang == "id" else names[code]
    return ""


def label(code: str, lang: str = "en") -> str:
    """``A05:2025 Injection``: the code and the name, as a report prints it."""
    said = name(code, lang)
    return f"{code} {said}" if said else code


def edition_of(raw: object) -> str:
    """The edition a project's reports count findings by, as stored."""
    return raw if isinstance(raw, str) and raw in EDITIONS else LEGACY_EDITION
