"""Pick the remediation advice a report shows for each finding.

Every finding gets one, from the most specific source available:

  1. ``header``   — a missing security header: the exact header and value to send.
  2. ``component``— a known-vulnerable version (the finding carries CVE ids):
                    upgrade, with the NVD entry for each CVE.
  3. ``library``  — the resolution library's guide for the CWE (stack-aware).
                    Not used for informational findings, whose CWE is often a
                    loose label (an IPv6 DNS record tagged CWE-200).
  4. ``engine``   — the scan engine's own advice (a Nuclei template's remediation).
  5. ``informational`` / ``generic`` — a plain next step when nothing else fits.

``action`` is the one-line recommendation used in summary tables and the roadmap.
"""

from __future__ import annotations

import re

from app.reporting.i18n import t

# header -> (recommended value, what it protects against: en, id)
_HEADERS: dict[str, tuple[str, str, str]] = {
    "content-security-policy": (
        "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        "limits where scripts, styles and frames may load from, which blunts cross-site "
        "scripting and data injection",
        "membatasi sumber skrip, gaya, dan bingkai yang boleh dimuat, sehingga meredam "
        "cross-site scripting dan injeksi data",
    ),
    "x-frame-options": (
        "DENY",
        "stops other sites from framing the page for clickjacking",
        "mencegah situs lain membingkai halaman untuk clickjacking",
    ),
    "x-content-type-options": (
        "nosniff",
        "stops browsers from guessing a response's type and running it as script",
        "mencegah peramban menebak tipe respons dan menjalankannya sebagai skrip",
    ),
    "referrer-policy": (
        "strict-origin-when-cross-origin",
        "keeps full URLs, which can carry tokens or IDs, from leaking to other sites",
        "mencegah URL lengkap, yang dapat memuat token atau ID, bocor ke situs lain",
    ),
    "permissions-policy": (
        "camera=(), microphone=(), geolocation=(), payment=()",
        "switches off browser features the site does not use, so injected code cannot use them",
        "menonaktifkan fitur peramban yang tidak dipakai situs, sehingga kode sisipan tidak "
        "dapat memakainya",
    ),
    "cross-origin-opener-policy": (
        "same-origin",
        "isolates the page from windows opened by other sites (cross-window attacks, XS-Leaks)",
        "mengisolasi halaman dari jendela yang dibuka situs lain (serangan lintas jendela, "
        "XS-Leaks)",
    ),
    "cross-origin-resource-policy": (
        "same-origin",
        "stops other sites from embedding or reading the site's resources (Spectre-style "
        "side channels, hotlinking)",
        "mencegah situs lain menyematkan atau membaca sumber daya situs (kanal samping gaya "
        "Spectre, hotlinking)",
    ),
    "strict-transport-security": (
        "max-age=31536000; includeSubDomains",
        "forces HTTPS on every visit, so connections cannot be downgraded and intercepted",
        "memaksa HTTPS pada setiap kunjungan, sehingga koneksi tidak dapat diturunkan dan disadap",
    ),
}

_HEADER_REFS = ["https://owasp.org/www-project-secure-headers/"]
_HEADER_RE = re.compile(r"^Missing security header:\s*([a-z0-9-]+)", re.I)


def _first_sentence(text: str) -> str:
    text = " ".join(text.split())
    m = re.match(r"(.+?[.!?])(\s|$)", text)
    return (m.group(1) if m else text)[:220]


def _header(header: str, lang: str) -> dict | None:
    spec = _HEADERS.get(header.lower())
    if spec is None:
        return None
    value, why_en, why_id = spec
    name = "-".join(p.capitalize() for p in header.split("-"))
    return {
        "source": "header",
        "title": t(lang, "mit.header.title", header=name),
        "summary": t(
            lang, "mit.header.summary", header=name, why=why_id if lang == "id" else why_en
        ),
        "short_term": t(lang, "mit.header.short"),
        "permanent_fix": t(lang, "mit.header.permanent", header=name, value=value),
        "code_example": f"{name}: {value}",
        "code_language": "http",
        "references": _HEADER_REFS,
        "action": t(lang, "mit.header.action", header=name, value=value),
    }


def _component(f: dict, lang: str) -> dict:
    cves = [c.strip() for c in f["cve"].split(",") if c.strip()]
    return {
        "source": "component",
        "title": t(lang, "mit.component.title"),
        "summary": f["description"] or t(lang, "mit.component.summary"),
        "short_term": t(lang, "mit.component.short"),
        "permanent_fix": t(lang, "mit.component.permanent", cves=", ".join(cves)),
        "code_example": "",
        "code_language": "",
        "references": [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cves],
        "action": t(lang, "mit.component.action", cves=", ".join(cves[:3])),
    }


def _library(guide: dict) -> dict:
    return {
        **guide,
        "source": "library",
        "action": _first_sentence(guide["short_term"] or guide["permanent_fix"]),
    }


def _engine(f: dict, lang: str) -> dict:
    return {
        "source": "engine",
        "title": t(lang, "mit.engine.title"),
        "summary": "",
        "short_term": "",
        "permanent_fix": f["remediation"],
        "code_example": "",
        "code_language": "",
        "references": f["references"],
        "action": _first_sentence(f["remediation"]),
    }


def _fallback(f: dict, lang: str) -> dict:
    kind = "informational" if f["severity"] == "info" else "generic"
    return {
        "source": kind,
        "title": t(lang, f"mit.{kind}.title"),
        "summary": "",
        "short_term": t(lang, f"mit.{kind}.short"),
        "permanent_fix": t(lang, f"mit.{kind}.permanent"),
        "code_example": "",
        "code_language": "",
        "references": f["references"]
        or (
            [f"https://cwe.mitre.org/data/definitions/{f['cwe'][4:]}.html"]
            if f["cwe"].startswith("CWE-") and f["cwe"] != "CWE-0"
            else []
        ),
        "action": t(lang, f"mit.{kind}.action"),
    }


def mitigation_for(f: dict, guide: dict | None, lang: str) -> dict:
    """The advice for one report finding (a dataset finding dict)."""
    m = _HEADER_RE.match(f["title"])
    if m and (h := _header(f["param"] or m.group(1), lang)):
        return h
    if f["cve"]:
        return _component(f, lang)
    if guide is not None and f["severity"] != "info":
        return _library(guide)
    if f["remediation"]:
        return _engine(f, lang)
    return _fallback(f, lang)
