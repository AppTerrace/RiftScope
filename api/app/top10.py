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
  (:func:`api_ours`) and follows where the coverage catalog
  (app/methodology.py) files it. Two numbers the tenth entry cites — CWE-20
  and CWE-200 — are left out: half of every list could claim them.

None of the tables is in this module. Each list is a file the registry
found (app/standards_registry.py), and an edition that is added as a file is
read like the two before it: :func:`editions` names it, a finding is filed
under it by its weakness, and a project can count by it. What is ours and
not OWASP's — which of two categories a weakness is read as, how one edition
is carried on in the next, the API list where its pages leave it open, the
names in Bahasa Indonesia — is one more file, with a version of its own and
the reason beside each choice (``riftscope_top10_choices.json``). A list
that says itself what it continues (``continues`` in its file) is taken at
its word before ours.

An engine that names a weakness and no category (ZAP, Nuclei) has its 2021
category filled in from the weakness when its finding is normalized
(app/scanning/normalize.py), so that it is filed as a built-in check's is.

The names in English are OWASP's. In Bahasa Indonesia the names of 2021 are
those of OWASP's own translation of that list; the 2025 list and the API
list have none, and theirs are ours.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from app import standards_registry as registry

# The lists, as the registry names them (app/standards_registry.py).
TOP10, API_TOP10 = "owasp_top10", "owasp_api_top10"
CHOICES = "riftscope_top10_choices"
# The list for applications built on a language model, and the table of ours
# that says which weakness is which of its entries: the list cites none.
LLM_TOP10 = "owasp_llm_top10"
AI_CHOICES = "riftscope_ai_lists"
# The list for agentic applications, whose entries carry no year (ASI01),
# and the AI Testing Guide, whose tests are no list of weaknesses: a finding
# is filed under an entry or a test of these only by the check that filed it
# (the same table, ``by_check``).
AGENTIC_TOP10 = "owasp_agentic_top10"
AITG = "owasp_aitg"
BY_CHECK = "check:"  # what the basis of a mapping made by its check begins with

Y2021, Y2025 = "2021", "2025"
API_2023 = "api_2023"
# What a project had before it could choose.
LEGACY_EDITION = Y2021

_CWE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_CODE = re.compile(r"\b(A\d{2})(?::(\d{4}))?\b", re.IGNORECASE)


# ── the lists there are ──────────────────────────────────────────────────────


def editions() -> tuple[str, ...]:
    """The editions of the Top 10 that are installed, oldest first."""
    return registry.versions(TOP10)


def api_lists() -> tuple[str, ...]:
    """The API lists that are installed, each by the key a finding is shown
    with (``api_2023``), oldest first."""
    return tuple(f"api_{version}" for version in registry.versions(API_TOP10))


def lists() -> dict[str, tuple[str, str]]:
    """Every list a finding can be filed under: the key it is shown with →
    the standard and version a mapping names (app/mappings.py)."""
    out = {edition: (TOP10, edition) for edition in editions()}
    out.update({f"api_{version}": (API_TOP10, version) for version in registry.versions(API_TOP10)})
    out.update({f"llm_{version}": (LLM_TOP10, version) for version in registry.versions(LLM_TOP10)})
    out.update(
        {f"asi_{version}": (AGENTIC_TOP10, version) for version in registry.versions(AGENTIC_TOP10)}
    )
    return out


def ai_lists() -> tuple[str, ...]:
    """The lists for AI applications a finding can be filed under, each by
    the key it is shown with (``llm_2026``, ``asi_2026``), oldest first: the
    list for applications built on a language model, then the list for
    agentic applications."""
    return (
        *(f"llm_{version}" for version in registry.versions(LLM_TOP10)),
        *(f"asi_{version}" for version in registry.versions(AGENTIC_TOP10)),
    )


def standard(which: str) -> registry.Standard:
    """The file one list was read from."""
    try:
        return registry.get(*lists()[which])
    except KeyError:
        raise registry.RegistryError(f"no Top 10 list {which!r} is installed") from None


def document(which: str) -> dict[str, Any]:
    """One of the vendored lists, as it was fetched: with its source."""
    return standard(which).document


def categories(which: str) -> dict[str, str]:
    """The categories of one list, in its order: code → OWASP's name."""
    return {code: entry["name"] for code, entry in document(which)["categories"].items()}


# ── our own choices, where the lists leave one open ──────────────────────────


@registry.cached
def _choices() -> dict[str, Any]:
    found = registry.versions(CHOICES)
    return registry.get(CHOICES, found[-1]).document if found else {}


def _chosen(part: str, which: str) -> dict[str, Any]:
    named = "/".join(lists()[which])
    section = _choices().get(part) or {}
    value = section.get(named)
    return value if isinstance(value, dict) else {}


def stored_edition() -> str:
    """The edition whose category a finding stores."""
    return str((_choices().get("stored_edition") or {}).get("is") or Y2021)


def new_project_edition() -> str:
    """What a new project counts by until somebody chooses."""
    wanted = str((_choices().get("new_projects_count_by") or {}).get("is") or "")
    return wanted if wanted in editions() else editions()[-1]


@registry.cached
def one_of_two(which: str) -> dict[int, str]:
    """A weakness two categories of ``which`` name: the one it is read as."""
    return {int(cwe): entry["is"] for cwe, entry in _chosen("one_of_two", which).items()}


@registry.cached
def continues(which: str) -> tuple[str, dict[str, str]]:
    """How the list before ``which`` is carried on in it: the edition it
    continues, and each of that edition's categories as one of this. A list
    that says so itself (``continues`` in its file) is taken at its word;
    otherwise the reading is ours (the choices file). ("", {}) for a list
    with neither."""
    own = document(which).get("continues")
    said = own if isinstance(own, dict) else _chosen("continues", which)
    table = said.get("map")
    carried = {str(k): str(v) for k, v in table.items()} if isinstance(table, dict) else {}
    return str(said.get("from") or ""), carried


@registry.cached
def api_ours(which: str = API_2023) -> dict[int, str]:
    """The API list, where its pages do not settle it: a weakness two
    entries cite, and weaknesses the engine files that no entry cites."""
    ours = _chosen("api", which).get("ours") or {}
    return {int(cwe): entry["is"] for cwe, entry in ours.items()}


@registry.cached
def api_left_out(which: str = API_2023) -> frozenset[int]:
    left = _chosen("api", which).get("left_out") or {}
    return frozenset(int(cwe) for cwe in left.get("cwes") or [])


@registry.cached
def ai_ours(which: str) -> dict[int, str]:
    """The entries of a list for AI applications a weakness is filed under,
    by our own table (``riftscope_ai_lists``, its newest version): weakness
    number → entry. An edition the table has no part for is filed under by
    nothing."""
    found = registry.versions(AI_CHOICES)
    if not found:
        return {}
    table = registry.get(AI_CHOICES, found[-1])
    section = (table.document.get("by_weakness") or {}).get("/".join(lists()[which])) or {}
    entries = categories(which)
    out: dict[int, str] = {}
    for cwe, row in section.items():
        entry = row.get("entry") if isinstance(row, dict) else None
        if entry not in entries or not str(cwe).isdigit() or not str(row.get("why") or "").strip():
            raise registry.RegistryError(
                f"{table.file}: CWE-{cwe} is filed under {entry!r}, which is no entry of "
                f"{standard(which).title}, or says no reason"
            )
        out[int(cwe)] = str(entry)
    return out


def _ai_table() -> registry.Standard | None:
    found = registry.versions(AI_CHOICES)
    return registry.get(AI_CHOICES, found[-1]) if found else None


@registry.cached
def ai_by_check(which: str) -> dict[str, str]:
    """The entries of a list for AI applications a finding is filed under
    because of the check that filed it (``by_check`` of the same table):
    check id → entry. What a check observes on a target declared an AI
    application says which entry it is, where its weakness alone does not."""
    table = _ai_table()
    if table is None:
        return {}
    section = (table.document.get("by_check") or {}).get("/".join(lists()[which])) or {}
    entries = categories(which)
    out: dict[str, str] = {}
    for check, row in section.items():
        entry = row.get("entry") if isinstance(row, dict) else None
        if entry not in entries or not str(row.get("why") or "").strip():
            raise registry.RegistryError(
                f"{table.file}: the check {check} is filed under {entry!r}, which is no entry "
                f"of {standard(which).title}, or says no reason"
            )
        out[str(check)] = str(entry)
    return out


@registry.cached
def ai_tests() -> dict[str, tuple[tuple[str, str, str], ...]]:
    """The tests of the AI Testing Guide a finding is filed under because of
    the check that filed it: check id → ``(standard, version, test)``, for
    each version of the guide the table has a part for. A test the installed
    guide does not hold is refused."""
    table = _ai_table()
    if table is None:
        return {}
    out: dict[str, list[tuple[str, str, str]]] = {}
    for version in registry.versions(AITG):
        section = (table.document.get("by_check") or {}).get(f"{AITG}/{version}") or {}
        held = {
            case["id"]
            for area in registry.get(AITG, version).document.get("areas") or []
            for case in area.get("cases") or []
        }
        for check, row in section.items():
            tests = row.get("tests") if isinstance(row, dict) else None
            if (
                not isinstance(tests, list)
                or not tests
                or any(test not in held for test in tests)
                or not str(row.get("why") or "").strip()
            ):
                raise registry.RegistryError(
                    f"{table.file}: the check {check} is filed under {tests!r}, which is no "
                    f"test of the guide's version {version}, or says no reason"
                )
            out.setdefault(str(check), []).extend((AITG, version, str(test)) for test in tests)
    return {check: tuple(found) for check, found in out.items()}


@registry.cached
def names_id() -> dict[str, str]:
    """Category names in Bahasa Indonesia, by code."""
    out: dict[str, str] = {}
    for key, part in (_choices().get("names_id") or {}).items():
        if isinstance(part, dict) and isinstance(part.get("names"), dict) and "/" in key:
            out.update({str(code): str(said) for code, said in part["names"].items()})
    return out


@registry.cached
def _by_cwe(which: str) -> dict[int, str]:
    cited: dict[int, list[str]] = {}
    for code, entry in document(which)["categories"].items():
        for cwe in entry["cwes"]:
            cited.setdefault(int(cwe), []).append(code)
    if lists()[which][0] == API_TOP10:
        # Only what one entry alone cites is the standard's own answer.
        out = {cwe: codes[0] for cwe, codes in cited.items() if len(codes) == 1}
        out.update(api_ours(which))
        left = api_left_out(which)
        return {cwe: code for cwe, code in out.items() if cwe not in left}
    out = {cwe: codes[0] for cwe, codes in cited.items()}
    out.update(one_of_two(which))
    return out


# Names from before the tables were data: read when asked for, so that a list
# that was added is seen (PEP 562).
_COMPUTED: dict[str, Callable[[], Any]] = {
    "EDITIONS": editions,
    "NEW_PROJECT_EDITION": new_project_edition,
    "CONTINUES_AS": lambda: continues(Y2025)[1],
    "_API_OURS": api_ours,
    "_API_LEFT_OUT": api_left_out,
    "_NAMES_ID": names_id,
    "_ONE_OF_TWO": lambda: {
        (edition, cwe): code for edition in editions() for cwe, code in one_of_two(edition).items()
    },
}


def __getattr__(name: str) -> Any:
    if name in _COMPUTED:
        return _COMPUTED[name]()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# Why two editions do not say the same of one finding, as a reader is told.
_DIFFERS = {
    "filed": {
        "en": (
            "Filed under {filed}, by the check or by a person. OWASP's {edition} list itself "
            "puts {cwe} in {listed}, and a later edition follows the weakness, not this category."
        ),
        "id": (
            "Dicatat pada {filed}, oleh pemeriksaan atau oleh orang. Daftar OWASP {edition} "
            "sendiri menempatkan {cwe} pada {listed}, dan edisi berikutnya mengikuti "
            "kelemahannya, bukan kategori ini."
        ),
    },
    "moved": {
        "en": (
            "{before} is carried on as {expected} in the {edition} list, but that list puts "
            "{cwe} in {category}: the weakness decides."
        ),
        "id": (
            "{before} dilanjutkan sebagai {expected} pada daftar {edition}, tetapi daftar itu "
            "menempatkan {cwe} pada {category}: kelemahannya yang menentukan."
        ),
    },
}


def explain(filed: dict[str, tuple[str, str, str]], cwe: str, lang: str = "en") -> dict[str, str]:
    """Where the editions do not say the same of one finding, why: a sentence
    per edition that differs, nothing for one that agrees.

    ``filed``: the finding's category per edition, each with how it was
    arrived at and from what — as :func:`derived` gives it, or as its
    mapping rows hold it. Two things can make editions differ, and each is
    said where it applies:

    - the category a check or a person filed is not the one the list of the
      same edition puts the finding's weakness in (a lower account creating
      an administrator is filed as broken access control, A01:2021, while
      the 2021 list has CWE-269 under insecure design);
    - a later list puts the weakness somewhere else than in the category
      that carries the earlier one on (:func:`continues`).
    """
    number = _number(cwe)
    weakness = f"CWE-{number}" if number is not None else ""
    said = _DIFFERS
    out: dict[str, str] = {}
    for edition in editions():
        if edition not in filed:
            continue
        category, how, _basis = filed[edition]
        by_list = from_cwe(cwe, edition)
        if how in (FILED, WRITTEN) and weakness and by_list and by_list != category:
            out[edition] = (
                said["filed"]
                .get(lang, said["filed"]["en"])
                .format(filed=category, edition=edition, cwe=weakness, listed=by_list)
            )
            continue
        earlier, carried = continues(edition)
        before = filed.get(earlier, ("", "", ""))[0]
        expected = carried.get(before, "")
        if how == BY_CWE and weakness and expected and expected != category:
            out[edition] = (
                said["moved"]
                .get(lang, said["moved"]["en"])
                .format(
                    before=before,
                    expected=expected,
                    edition=edition,
                    cwe=weakness,
                    category=category,
                )
            )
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
    kept_as = stored_edition()
    m = _CODE.search(owasp_category or "")
    if not m or m.group(2) not in (None, kept_as):
        return ""
    code = f"{m.group(1).upper()}:{kept_as}"
    return code if code in categories(kept_as) else ""


def _carried(edition: str, earlier: dict[str, str]) -> tuple[str, str]:
    """The category of ``edition`` that an earlier edition's category
    continues as, with that earlier category ("", "" for none)."""
    source, table = continues(edition)
    before = earlier.get(source, "")
    return (table.get(before, ""), before) if before else ("", "")


def category(cwe: str, owasp_category: str, edition: str) -> str:
    """The category of ``edition`` a finding is filed under.

    The stored edition (2021): what the finding stores, else what its
    weakness says. A later one: what its weakness says, else what the
    category of the edition before it continues as."""
    kept = stored(owasp_category)
    found: dict[str, str] = {}
    for each in editions():
        if each == stored_edition():
            found[each] = kept or from_cwe(cwe, each)
        else:
            found[each] = from_cwe(cwe, each) or _carried(each, found)[0]
        if each == edition:
            return found[each]
    return ""


# How a category was arrived at (app/mappings.py stores it with the
# category): the finding's own stored category; OWASP's list of the CWEs
# mapped to a category; the 2021 category as the 2025 list carries it on;
# our own choice for the API list; what a person wrote.
FILED, BY_CWE, CONTINUED, OURS, WRITTEN = "filed", "cwe", "continued", "ours", "person"


def derived(
    cwe: str, owasp_category: str, *, api: bool = False, check: str = ""
) -> dict[str, tuple[str, str, str]]:
    """The categories of :func:`shown`, each with how it was arrived at and
    from what: ``{list: (category, how, basis)}``. ``check``: the registered
    check that filed the finding, where one did — an entry of a list for AI
    applications may follow from it."""
    written = (owasp_category or "").strip()
    if written and not _CODE.search(written):
        return {}
    number = _number(cwe)
    weakness = f"CWE-{number}" if number is not None else ""
    out: dict[str, tuple[str, str, str]] = {}
    kept = stored(owasp_category)
    year = _CODE.search(written)
    found: dict[str, str] = {}
    for edition in editions():
        by_weakness = from_cwe(cwe, edition)
        if edition == stored_edition():
            if kept:
                out[edition] = (kept, FILED, "")
            elif by_weakness:
                out[edition] = (by_weakness, BY_CWE, weakness)
        elif (
            year
            and year.group(2) == edition
            and f"{year.group(1).upper()}:{edition}" in categories(edition)
        ):
            # A person wrote this edition's category: it is what they wrote.
            out[edition] = (f"{year.group(1).upper()}:{edition}", WRITTEN, "")
        elif by_weakness:
            out[edition] = (by_weakness, BY_CWE, weakness)
        else:
            carried, before = _carried(edition, found)
            if carried:
                out[edition] = (carried, CONTINUED, before)
        # What a later edition carries on: this edition's category by the
        # finding's own filing and weakness, not by what a person wrote.
        if edition == stored_edition():
            found[edition] = kept or by_weakness
        else:
            found[edition] = by_weakness or _carried(edition, found)[0]
    if api:
        for which in api_lists():
            filed = api_category(cwe, which)
            if filed:
                ours = number in api_ours(which)
                out[which] = (filed, OURS if ours else BY_CWE, weakness)
    # A list for AI applications cites no weakness: an entry of one is a
    # finding's only by our own table, whatever the target — by the check
    # that filed it where the table names the check (it observed what the
    # entry is about), else by its weakness.
    for which in ai_lists():
        by_check = ai_by_check(which).get(check) if check else None
        if by_check:
            out[which] = (by_check, OURS, f"{BY_CHECK}{check}")
            continue
        entry = ai_ours(which).get(number) if number is not None else None
        if entry:
            out[which] = (entry, OURS, weakness)
    return out


def shown(cwe: str, owasp_category: str, *, api: bool = False, check: str = "") -> dict[str, str]:
    """The categories a finding is shown with: of 2021 and of 2025, and of
    the API list where ``api`` (its target is an API) — those there are. A
    finding filed under another list altogether (an app's, under the Mobile
    Top 10) is not read as the web lists'."""
    return {
        key: code
        for key, (code, _how, _basis) in derived(cwe, owasp_category, api=api, check=check).items()
    }


def api_category(cwe: str, which: str = API_2023) -> str:
    """The entry of the API Security Top 10 a weakness belongs to ("" for
    one that is no entry's)."""
    number = _number(cwe)
    return _by_cwe(which).get(number, "") if number is not None else ""


def name(code: str, lang: str = "en") -> str:
    """A category's name: OWASP's in English, and in Bahasa Indonesia as the
    module says above ("" for a code no list holds)."""
    for which in lists():
        names = categories(which)
        if code in names:
            return names_id().get(code, names[code]) if lang == "id" else names[code]
    return ""


def label(code: str, lang: str = "en") -> str:
    """``A05:2025 Injection``: the code and the name, as a report prints it."""
    said = name(code, lang)
    return f"{code} {said}" if said else code


def edition_of(raw: object) -> str:
    """The edition a project's reports count findings by, as stored."""
    return raw if isinstance(raw, str) and raw in editions() else LEGACY_EDITION
