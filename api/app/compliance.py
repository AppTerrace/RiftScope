"""Compliance frameworks, and which of their controls a weakness bears on.

None of the tables is in this module. Each framework is a file the registry
found (app/standards_registry.py; kind ``controls``): its name, version,
where it was read and what it was checked against, the kind of target it is
written for, and its controls with a title in English and in Bahasa
Indonesia. The weakness classes, and the controls of each framework a class
bears on, are one more file, ours, with a version of its own
(``riftscope_weakness_classes.json``). It says which version of each
framework it was written for: that version is the one read, so a newer
version of a framework that is installed beside it changes no mapping until
the classes are written for it. A framework that is added as a file can be
chosen for a project and mapped to by a person at once; it is proposed for
a weakness once the classes name its controls.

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
read the files against them (each file's ``note`` says what it was checked
against).

OWASP ASVS 5.0.0 stands beside 4.0.3 (28 November 2026). Its chapter and
section identifiers and names were checked against OWASP's own published
list of the 345 requirements (app/standards/owasp_asvs_5.0.0.json, fetched
from the project's repository at its v5.0.0 tag; a test holds every
identifier here to it). Version 5.0 publishes no CWE for a requirement, as
4.0.3 did, so there was nothing of the standard's own to check the mapping
against: each weakness class was placed by reading the requirements of the
section named — SQL injection under V1.2 because V1.2.4 asks for
parameterized queries, a session not renewed at sign-in under V7.2 because
V7.2.4 asks for a new token. A section is cited, not a requirement, as for
4.0.3: which requirement a finding fails is the assessor's to say. The two
versions number their chapters differently (V5 is validation in 4.0.3 and
file handling in 5.0), so they are two frameworks here and a project is held
to either, or both: one that chose nothing keeps 4.0.3, and a new project
starts with 5.0.

Peraturan BSSN 4/2021 is in the catalog for an Indonesian government system
(Sistem Pemerintahan Berbasis Elektronik). It was read on 27 and 28 November
2026 in a copy of the regulation as promulgated (Berita Negara 2021 No. 541;
app/standards/bssn_4_2021.json says where, with the file's hash): the state
gazette's own address and BSSN's did not answer. What is catalogued is its
technical standard for web applications: the thirteen security functions of
Pasal 26, whose procedures are in Pasal 27, and the periodic security test
of Pasal 25 ayat (4). The functions are, one for one and in the same order,
the subjects of chapters V2 to V14 of ASVS 4.0 — authentication, session
management, access control, input validation, stored cryptography, errors
and logging, data protection, communications, malicious code, business
logic, files, APIs, configuration. That is our observation from the two
texts, not something the regulation says, and the mapping does not rest on
it: each weakness class was placed by reading the procedures of Pasal 27
(the ``basis`` of each class in the file of classes names the one it was
placed by) — SQL injection under function
(d) because Ps. 27(4)h asks for protection against database injection, a
login that does not limit wrong passwords under (a) because Ps. 27(1)d asks
for a maximum number of them. A function is cited, not one of its
procedures: several are worded too briefly to tell which weakness they mean.
Nobody who administers the regulation has read the mapping. Its standard for
mobile applications (Pasal 28 and 29) is not catalogued.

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
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from app import standards_registry as registry

# The frameworks that ship, by the id of each one's file (app/standards).
PCI, ISO, ASVS, MASVS = "pci_dss", "iso_27001", "owasp_asvs", "owasp_masvs"
ASVS5 = "owasp_asvs_5"
OJK, BI, PDP = "ojk_bank", "bi_payment", "uu_pdp"
BSSN = "bssn_spbe"
CSF = "nist_csf"

# The file of weakness classes: ours (app/standards/riftscope_weakness_classes.json).
CLASSES = "riftscope_weakness_classes"

ANY, WEB, MOBILE = "any", "web", "mobile"


@dataclass(frozen=True)
class Framework:
    key: str
    label: str  # as a report names it, with the version it was read from
    short: str  # in a badge or a table cell
    # The version of the standard the controls were read from: for a
    # regulator's rules, the instruments by number and year. Stored with each
    # control a finding is mapped to (app/mappings.py), so that a later
    # version under the same key does not restate an older finding.
    version: str = ""
    # Applies to findings on a mobile app only (and then stands in for ASVS).
    mobile: bool = False
    # For a regulator's rules: the instruments the controls are cited from —
    # number, year, subject — and where each was read.
    citation: tuple[tuple[str, str], ...] = ()
    # The controls under which a periodic security test is due: what a report
    # of such a test says it serves. None for a standard that sets no such
    # duty in what is catalogued here.
    testing: tuple[str, ...] = ()
    # What kind of target it is written for: any, a web application or
    # service, or a mobile app.
    applies_to: str = ANY
    # As a report in Bahasa Indonesia names it.
    label_id: str = ""

    def applies(self, mobile: bool) -> bool:
        """Whether a finding on that kind of target is read against it."""
        return self.applies_to == ANY or (self.applies_to == MOBILE) == mobile


@dataclass(frozen=True)
class Topic:
    """A class of weakness, and the controls a finding of that class bears on."""

    key: str
    # Completes "…, because the finding is about <why>".
    why: str
    cwes: tuple[int, ...]
    # Per framework, the controls: as the file of classes has them.
    controls: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    # CWEs that are this class on a mobile app, where the same CWE is another
    # class on the web: an app's analysis reports what it was built without
    # under CWE-693, which a web scan uses for a header a browser reads.
    mobile_cwes: tuple[int, ...] = ()

    @property
    def pci(self) -> tuple[str, ...]:
        return self.controls.get(PCI, ())

    @property
    def iso(self) -> tuple[str, ...]:
        return self.controls.get(ISO, ())

    @property
    def asvs(self) -> tuple[str, ...]:
        return self.controls.get(ASVS, ())

    @property
    def asvs5(self) -> tuple[str, ...]:
        return self.controls.get(ASVS5, ())

    @property
    def masvs(self) -> tuple[str, ...]:
        return self.controls.get(MASVS, ())

    def refs(
        self, *, mobile: bool, frameworks: tuple[str, ...] | None = None
    ) -> list[tuple[str, str]]:
        """The controls this class bears on, among ``frameworks`` (None: the
        four the catalog has always carried). A mobile app is verified
        against MASVS; ASVS is written for web applications and services."""
        chosen = default_frameworks() if frameworks is None else frameworks
        return [
            (key, control)
            for key, fw in all_frameworks().items()
            if key in chosen and fw.applies(mobile)
            for control in self.controls.get(key, ())
        ]


# ── the files ────────────────────────────────────────────────────────────────


@registry.cached
def _classes() -> dict[str, Any]:
    found = registry.versions(CLASSES)
    if not found:
        raise registry.RegistryError("no file of weakness classes is installed")
    return registry.get(CLASSES, found[-1]).document


@registry.cached
def _files() -> dict[str, registry.Standard]:
    """The file of each framework, in the catalog's order: of the version
    the weakness classes were written for, else the newest installed. A
    framework the classes do not order stands after those they do."""
    classes = _classes()
    order = [str(key) for key in classes.get("frameworks_in_order") or []]
    written_for = classes.get("written_for") or {}
    keys = {standard.id for standard in registry.of_kind(registry.CONTROLS)}
    out: dict[str, registry.Standard] = {}
    for key in sorted(keys, key=lambda k: (order.index(k) if k in order else len(order), k)):
        versions = registry.versions(key)
        wanted = str(written_for.get(key) or "")
        out[key] = registry.get(key, wanted if wanted in versions else versions[-1])
    return out


@registry.cached
def all_frameworks() -> dict[str, Framework]:
    """Every framework that is installed, in the catalog's order."""
    out: dict[str, Framework] = {}
    for key, read in _files().items():
        doc = read.document
        applies_to = str(doc.get("applies_to") or ANY)
        out[key] = Framework(
            key,
            read.title,
            str(doc.get("short") or key),
            version=read.version,
            mobile=applies_to == MOBILE,
            citation=tuple((str(t), str(u)) for t, u in doc.get("citation") or []),
            testing=tuple(str(c) for c in doc.get("testing") or []),
            applies_to=applies_to,
            label_id=str(doc.get("standard_id") or ""),
        )
    return out


def _titles(lang: str) -> dict[str, dict[str, str]]:
    return {
        key: {
            str(control): str(titles.get(lang) or titles.get("en") or "")
            for control, titles in (read.document.get("controls") or {}).items()
        }
        for key, read in _files().items()
    }


@registry.cached
def all_controls() -> dict[str, dict[str, str]]:
    """The catalog: per framework, each control's identifier and title."""
    return _titles("en")


@registry.cached
def titles_id() -> dict[str, dict[str, str]]:
    """The same in Bahasa Indonesia (the English title where there is none)."""
    return _titles("id")


@registry.cached
def all_topics() -> tuple[Topic, ...]:
    return tuple(
        Topic(
            str(entry["key"]),
            str(entry["why"]),
            tuple(int(cwe) for cwe in entry.get("cwes") or []),
            controls={
                str(key): tuple(str(c) for c in ids)
                for key, ids in (entry.get("controls") or {}).items()
            },
            mobile_cwes=tuple(int(cwe) for cwe in entry.get("mobile_cwes") or []),
        )
        for entry in _classes().get("classes") or []
    )


def _held_to(which: str) -> tuple[str, ...]:
    named = (_classes().get("held_to") or {}).get(which) or []
    return tuple(str(key) for key in named if key in all_frameworks())


def default_frameworks() -> tuple[str, ...]:
    """What a project is held to that chose nothing: the four standards the
    catalog has always carried."""
    return _held_to("a_project_that_chose_nothing")


def new_project_frameworks() -> tuple[str, ...]:
    """What a new project is held to until somebody chooses: the same, with
    the current version of ASVS in the place of 4.0.3."""
    return _held_to("a_new_project")


def max_controls() -> int:
    return int(_classes().get("max_controls") or 16)


@registry.cached
def _by_key() -> dict[str, Topic]:
    return {topic.key: topic for topic in all_topics()}


@registry.cached
def _by_cwe() -> dict[int, Topic]:
    return {cwe: topic for topic in all_topics() for cwe in topic.cwes}


@registry.cached
def _by_mobile_cwe() -> dict[int, Topic]:
    return {cwe: topic for topic in all_topics() for cwe in topic.mobile_cwes}


def _by_owasp() -> dict[str, str]:
    """Where the CWE is not one we know, the OWASP Top 10:2021 category
    still says what kind of weakness it is. (Only the 2021 list: the numbers
    mean other things in other years.)"""
    classes = (_classes().get("by_top10_2021") or {}).get("classes") or {}
    return {str(code): str(key) for code, key in classes.items()}


def _baseline() -> tuple[tuple[str, str], ...]:
    """What any vulnerability bears on, whatever its kind: it has to be
    ranked and dealt with. Used alone when nothing more specific is known."""
    named = (_classes().get("every_vulnerability") or {}).get("controls") or []
    return tuple((str(f), str(c)) for f, c in named)


def _baseline_why() -> str:
    return str((_classes().get("every_vulnerability") or {}).get("why") or "")


def by_choice() -> frozenset[tuple[str, str]]:
    """Controls the catalog holds and no weakness class leads to: for a
    person, or the agent, to choose where they apply — because that depends
    on what the application is, which a weakness class does not say."""
    return frozenset(
        (str(entry["framework"]), str(entry["control"]))
        for entry in _classes().get("for_a_person_to_choose") or []
    )


def _regulators() -> dict[str, dict[str, tuple[str, ...]]]:
    return {
        topic.key: {key: topic.controls[key] for key in (OJK, BI, PDP) if key in topic.controls}
        for topic in all_topics()
        if any(key in topic.controls for key in (OJK, BI, PDP))
    }


def _bssn_of() -> dict[str, str]:
    return {
        topic.key: "".join(control[len("Ps. 26(") : -1] for control in topic.controls[BSSN])
        for topic in all_topics()
        if topic.controls.get(BSSN)
    }


# The names from before the catalog was data: read when asked for, so that a
# framework that was added is seen (PEP 562).
_COMPUTED: dict[str, Callable[[], Any]] = {
    "FRAMEWORKS": all_frameworks,
    "CONTROLS": all_controls,
    "TOPICS": all_topics,
    "DEFAULT_FRAMEWORKS": default_frameworks,
    "NEW_PROJECT_FRAMEWORKS": new_project_frameworks,
    "WEB_ONLY": lambda: frozenset(k for k, fw in all_frameworks().items() if fw.applies_to == WEB),
    "MAX_CONTROLS": max_controls,
    "BY_CHOICE": by_choice,
    "REGULATORS": _regulators,
    "_BSSN_OF": _bssn_of,
    "_BY_KEY": _by_key,
    "_BY_CWE": _by_cwe,
    "_BY_MOBILE_CWE": _by_mobile_cwe,
    "_BY_OWASP": _by_owasp,
    "_BASELINE": _baseline,
    "_BASELINE_WHY": _baseline_why,
}


def __getattr__(name: str) -> Any:
    if name in _COMPUTED:
        return _COMPUTED[name]()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_CWE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_OWASP = re.compile(r"\b(A\d{2})(?::(\d{4}))?\b", re.IGNORECASE)
_OWASP_YEAR = "2021"


def known(framework: object, control: object) -> bool:
    return (
        isinstance(framework, str)
        and isinstance(control, str)
        and control in all_controls().get(framework, {})
    )


def position(ref: tuple[str, str]) -> tuple[int, int]:
    """Where a control stands in the catalog: by framework, then in the
    standard's own order. One the catalog does not hold sorts after the rest."""
    framework, control = ref
    if not known(framework, control):
        return len(all_frameworks()), 0
    return (
        list(all_frameworks()).index(framework),
        list(all_controls()[framework]).index(control),
    )


def chosen(raw: object) -> tuple[str, ...]:
    """The frameworks a project chose, as stored — read again, and in the
    catalog's order. Nothing chosen (or nothing the catalog holds) is the
    four the catalog has always carried."""
    asked = {f for f in raw if isinstance(f, str)} if isinstance(raw, (list, tuple)) else set()
    kept = tuple(f for f in all_frameworks() if f in asked)
    return kept or default_frameworks()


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
        if mobile is not None and not all_frameworks()[framework].applies(mobile):
            continue
        reason = ref.get("reason")
        seen.setdefault((framework, control), reason.strip() if isinstance(reason, str) else "")
    ordered = sorted(seen, key=position)[: max_controls()]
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
        installed = all_frameworks()
        if frameworks is not None and framework in installed and framework not in frameworks:
            continue
        fw = installed.get(framework)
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
        for key, fw in all_frameworks().items()
        if key in frameworks
        for control in fw.testing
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
        for key, fw in all_frameworks().items()
        if key in frameworks and fw.citation
    ]


def _short(ref: dict[str, str]) -> str:
    # A MASVS identifier already names its framework.
    short, control = ref["framework_short"], ref["control"]
    return control if control.startswith(short) else f"{short} {control}"


def known_vulnerability_class() -> str:
    """The class a known vulnerability in a component belongs to, whatever
    its own weakness."""
    return str(_classes().get("known_vulnerability_class") or "components")


def topic_for(cwe: str, owasp_category: str, *, mobile: bool = False) -> Topic | None:
    """The weakness class a finding belongs to: by its CWE — as a mobile app
    reads it, for one — else by its OWASP Top 10 category. None when neither
    is one we know."""
    m = _CWE.search(cwe or "")
    if m and mobile and int(m.group(1)) in _by_mobile_cwe():
        return _by_mobile_cwe()[int(m.group(1))]
    if m and int(m.group(1)) in _by_cwe():
        return _by_cwe()[int(m.group(1))]
    m = _OWASP.search(owasp_category or "")
    # A category of another year's list is not read as this one's.
    if m and m.group(2) in (None, _OWASP_YEAR) and m.group(1).upper() in _by_owasp():
        return _by_key().get(_by_owasp()[m.group(1).upper()])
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
    known_class = known_vulnerability_class()
    if has_cve and known_class in _by_key() and (topic is None or topic.key != known_class):
        components = _by_key()[known_class]
        refs += [
            {"framework": f, "control": c, "reason": "It is a known vulnerability (CVE)."}
            for f, c in components.refs(mobile=mobile, frameworks=frameworks)
        ]
    if not refs:
        refs = [
            {"framework": f, "control": c, "reason": f"Applies because {_baseline_why()}."}
            for f, c in _baseline()
            if f in (default_frameworks() if frameworks is None else frameworks)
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
    for key, fw in all_frameworks().items():
        if key not in (default_frameworks() if frameworks is None else frameworks):
            continue
        if not fw.applies(mobile):
            continue
        lines.append(f"[{key}] {fw.label}")
        lines += [f"  {control}: {title}" for control, title in all_controls()[key].items()]
    return "\n".join(lines)
