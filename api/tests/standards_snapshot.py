"""What the standards tables answer, as one comparable document.

The tables a finding is filed by were Python literals and are data files
(app/standards). This builds, from the public functions alone, what they
answer for every weakness and category they know: the Top 10 categories a
finding is shown with, each with how it was arrived at; every category's name
in both languages; the controls proposed for each weakness class, per
framework; and the catalogue a model is given. tests/test_standards_snapshot.py
holds it to tests/fixtures/standards_snapshot.json, which was written from the
literals before they were moved.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from app import compliance, top10
from app.reporting import compliance_text

# Categories a finding may store beside its weakness: none, each of 2021's,
# one of another year, one of another list, and a word that is no code.
_STORED = (
    "",
    *(f"A{n:02d}:2021" for n in range(1, 11)),
    "A03",
    "A05:2025",
    "M3",
    "Injection",
)
_BEYOND = (0, 1, 99999)  # weaknesses no list or class names


def _weaknesses() -> list[int]:
    seen: set[int] = set(_BEYOND)
    for which in (top10.Y2021, top10.Y2025, top10.API_2023):
        for entry in top10.document(which)["categories"].values():
            seen.update(int(c) for c in entry["cwes"])
    for topic in compliance.TOPICS:
        seen.update(topic.cwes)
        seen.update(topic.mobile_cwes)
    return sorted(seen)


def _filed(cwe: str, stored: str) -> dict[str, Any]:
    return {
        "web": {k: list(v) for k, v in top10.derived(cwe, stored).items()},
        "api": {k: list(v) for k, v in top10.derived(cwe, stored, api=True).items()},
    }


def _digest(value: Any) -> str:
    said = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(said.encode()).hexdigest()[:16]


def _proposed(every: tuple[str, ...], cwe: str, stored: str = "") -> dict[str, Any]:
    return {
        "web": list(compliance.suggest(cwe, stored, frameworks=every)),
        "mobile": list(compliance.suggest(cwe, stored, mobile=True, frameworks=every)),
        "cve": list(compliance.suggest(cwe, stored, has_cve=True, frameworks=every)),
        "default": list(compliance.suggest(cwe, stored)),
    }


def build(frameworks: tuple[str, ...] | None = None) -> dict[str, Any]:
    """With ``frameworks``, what the tables answer for those alone (in the
    catalogue's order): a framework added since is left out, so that the
    document says whether adding it moved anything for the others."""
    weaknesses = _weaknesses()
    every = tuple(key for key in compliance.FRAMEWORKS if frameworks is None or key in frameworks)
    codes = [
        code
        for which in (top10.Y2021, top10.Y2025, top10.API_2023)
        for code in top10.categories(which)
    ]
    out: dict[str, Any] = {
        "top10": {
            "editions": list(top10.EDITIONS),
            "by_weakness": {f"CWE-{n}": _filed(f"CWE-{n}", "") for n in weaknesses},
            "by_stored": {
                stored: {cwe: _filed(cwe, stored) for cwe in ("", "CWE-79", "CWE-269", "CWE-918")}
                for stored in _STORED
            },
            "names": {code: [top10.name(code), top10.name(code, "id")] for code in codes},
            "labels": {code: [top10.label(code), top10.label(code, "id")] for code in codes},
        },
        "controls": {
            "frameworks": {
                key: {
                    "label": fw.label,
                    "short": fw.short,
                    "version": fw.version,
                    "mobile": fw.mobile,
                    "citation": [list(c) for c in fw.citation],
                    "testing": list(fw.testing),
                }
                for key, fw in compliance.FRAMEWORKS.items()
                if key in every
            },
            "defaults": [
                list(compliance.DEFAULT_FRAMEWORKS),
                list(compliance.NEW_PROJECT_FRAMEWORKS),
            ],
            "catalogue": {
                key: dict(controls) for key, controls in compliance.CONTROLS.items() if key in every
            },
            "max": compliance.MAX_CONTROLS,
            "in_bahasa": {
                key: {
                    "label": compliance_text.label(key, "id"),
                    "titles": {c: compliance_text.title(key, c, "id") for c in controls},
                }
                for key, controls in compliance.CONTROLS.items()
                if key in every
            },
            "by_choice": sorted(list(pair) for pair in compliance.BY_CHOICE if pair[0] in every),
            "web_only": sorted(key for key in compliance.WEB_ONLY if key in every),
            "by_weakness": {},
            "by_category": {},
            "catalog_text": {
                "web": compliance.catalog_text(mobile=False, frameworks=every),
                "mobile": compliance.catalog_text(mobile=True, frameworks=every),
                "default": compliance.catalog_text(mobile=False),
            },
            "cited": {lang: compliance.cited(every, lang) for lang in ("en", "id")},
            "testing_duties": {
                lang: compliance.testing_duties(every, lang) for lang in ("en", "id")
            },
        },
    }
    controls = out["controls"]
    # Every weakness by a digest of what is proposed for it, and one weakness
    # of each class in full, so that a difference can be read.
    in_full = {f"CWE-{topic.cwes[0]}" for topic in compliance.TOPICS if topic.cwes}
    in_full |= {f"CWE-{n}" for n in _BEYOND}
    controls["in_full"] = {}
    for n in weaknesses:
        cwe = f"CWE-{n}"
        proposed = _proposed(every, cwe)
        controls["by_weakness"][cwe] = {k: _digest(v) for k, v in proposed.items()}
        if cwe in in_full:
            controls["in_full"][cwe] = proposed["web"]
    for stored in _STORED:
        proposed = _proposed(every, "", stored)
        controls["by_category"][stored] = {k: _digest(v) for k, v in proposed.items()}
    controls["in_full"]["A03:2021"] = _proposed(every, "", "A03:2021")["web"]
    return out
