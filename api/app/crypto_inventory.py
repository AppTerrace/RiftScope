"""The cryptographic inventory: which public-key algorithms a target was seen
to use, and what NIST IR 8547 says of each.

IR 8547 ("Transition to Post-Quantum Cryptography Standards") lists the
digital signature algorithms and key-establishment schemes a quantum computer
would break, and gives each a transition: its Tables 2 and 4 say "Deprecated
after 2030" and "Disallowed after 2035". An organization that has to plan
that migration first needs to know where such algorithms are in use. This
module is that list for what a scan and an app analysis read anyway:

    tls_key_exchange            the group a TLS server picks, or the kind of
                                key exchange of a TLS 1.2 cipher suite
    certificate_key             the public key of each certificate it sends
    certificate_signature       the algorithm each of them is signed with
    token_signature             the ``alg`` of a signed token of a session
    ssh_key_exchange            the key-exchange methods an SSH server offers
    ssh_host_key                the host-key algorithms it offers
    app_signing_key             the key of an app's signing certificate
    app_certificate_signature   the algorithm that certificate is signed with

**It is an inventory, not a rating.** Nothing here files a finding or scores
anything: an RSA certificate is what nearly every site has, and IR 8547
itself says such algorithms may still be used. What is weak today is reported
by the checks that judge it (app/scanning/tls_check.py, app/apk/checks.py).

No algorithm is named in this module. Two data files of the standards
registry hold them (app/standards_registry.py):

- ``nist_ir_8547_<version>.json``: the publication's tables, row for row;
- ``riftscope_crypto_names.json``: this product's own table of which name a
  protocol uses (a TLS group, a certificate's identifiers, a token's ``alg``,
  an SSH method) is which family, and which row of the publication that
  family has. It names the version of the publication it was written for,
  and that version is the one read.

So a new edition of IR 8547, a new TLS group or a new SSH method is a change
to a file. A name the table does not hold is listed as not recognised and
is not judged: that is said, never passed over.

Where it is kept: with the scan, under ``KEPT_UNDER`` in the entry of the
check that read it (``Scan.engines[<check>]["crypto"]``), as ``{"entries":
[…], "not_read": […]}``; an app's signing certificates are already kept
with its analysis (``ApkAnalysis.report["signing"]``). A token is never
kept: its ``alg`` and nothing else of it. docs/adr/0026 has the decision.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from app import standards_registry as registry

STANDARD = "nist_ir_8547"
NAMES = "riftscope_crypto_names"
# The key of a check's entry in ``Scan.engines`` the inventory is kept under.
KEPT_UNDER = "crypto"

TLS_KEY_EXCHANGE = "tls_key_exchange"
CERTIFICATE_KEY = "certificate_key"
CERTIFICATE_SIGNATURE = "certificate_signature"
TOKEN_SIGNATURE = "token_signature"  # noqa: S105 — a kind of use, not a credential
SSH_KEY_EXCHANGE = "ssh_key_exchange"
SSH_HOST_KEY = "ssh_host_key"
APP_SIGNING_KEY = "app_signing_key"
APP_CERTIFICATE_SIGNATURE = "app_certificate_signature"
# In the order a report lists them.
USAGES = (
    TLS_KEY_EXCHANGE,
    CERTIFICATE_KEY,
    CERTIFICATE_SIGNATURE,
    TOKEN_SIGNATURE,
    SSH_KEY_EXCHANGE,
    SSH_HOST_KEY,
    APP_SIGNING_KEY,
    APP_CERTIFICATE_SIGNATURE,
)

# How an entry was seen: a word a report has a sentence for
# (app/reporting/i18n.py, ``crypto.seen.*``).
OFFERED_POST_QUANTUM = "offered_post_quantum"  # the server's pick among the ML-KEM groups
OFFERED_CLASSICAL = "offered_classical"  # …among the classical groups
OF_CIPHER_SUITE = "of_cipher_suite"  # read off a TLS 1.2 cipher suite's name
SERVER_CERTIFICATE = "server_certificate"
CHAIN_CERTIFICATE = "chain_certificate"
SESSION_TOKEN = "session_token"  # noqa: S105 — a kind of observation, not a credential
SERVER_OFFERS = "server_offers"  # a name in an SSH server's list
SIGNING_CERTIFICATE = "signing_certificate"
SEEN = (
    OFFERED_POST_QUANTUM,
    OFFERED_CLASSICAL,
    OF_CIPHER_SUITE,
    SERVER_CERTIFICATE,
    CHAIN_CERTIFICATE,
    SESSION_TOKEN,
    SERVER_OFFERS,
    SIGNING_CERTIFICATE,
)

# What was asked for and not read (``crypto.not_read.*``).
NO_POST_QUANTUM_GROUP = "no_post_quantum_group"  # every ML-KEM group offered was refused
NO_CLASSICAL_GROUP = "no_classical_group"
GROUP_NOT_ASKED = "group_not_asked"  # the group probe could not be made, or got no answer
GROUP_NOT_READ_TLS12 = "group_not_read_tls12"  # TLS 1.2 names no group in its cipher suite
KEY_EXCHANGE_NOT_READ = "key_exchange_not_read"  # a cipher suite the table has no kind for
CERTIFICATE_PART_NOT_READ = "certificate_part_not_read"
CHAIN_NOT_SENT = "chain_not_sent"  # only the server's own certificate could be read
SSH_NOT_READ = "ssh_not_read"  # an SSH service did not send its algorithm lists
# …because it sends them only after the client's identification line, which
# the scan did not send (app/scanning/ssh_algorithms.py).
SSH_WAITS = "ssh_waits"
NOT_READ = (
    NO_POST_QUANTUM_GROUP,
    NO_CLASSICAL_GROUP,
    GROUP_NOT_ASKED,
    GROUP_NOT_READ_TLS12,
    KEY_EXCHANGE_NOT_READ,
    CERTIFICATE_PART_NOT_READ,
    CHAIN_NOT_SENT,
    SSH_NOT_READ,
    SSH_WAITS,
)

# What the tables say of an algorithm.
QUANTUM_VULNERABLE = "quantum_vulnerable"  # a row of Table 2 or 4: it has the two dates
BELOW_TABLE = "below_table"  # its family has a row, and it is weaker than the row covers
POST_QUANTUM = "post_quantum"  # a row of Table 3 or 5
HYBRID = "hybrid"  # several parts, one of them post-quantum (sections 3.2.1, 3.2.2)
COMBINED_UNLISTED = "combined_unlisted"  # several parts, none of them in Table 3 or 5
NOT_LISTED = "not_listed"  # a family the tables do not name; the table of names says why
NOT_RECOGNISED = "not_recognised"  # a name the table of names does not hold: not judged
STATUSES = (
    QUANTUM_VULNERABLE,
    BELOW_TABLE,
    POST_QUANTUM,
    HYBRID,
    COMBINED_UNLISTED,
    NOT_LISTED,
    NOT_RECOGNISED,
)

MAX_ENTRIES = 200  # of one check of one scan
MAX_NAME = 120
MAX_DETAIL = 200


class InventoryError(ValueError):
    """A table of names that cannot be read against the publication it names."""


# ── the two files ────────────────────────────────────────────────────────────


def names() -> registry.Standard | None:
    """This product's table of names in its newest version, or None."""
    versions = registry.versions(NAMES)
    return registry.get(NAMES, versions[-1]) if versions else None


def standard() -> registry.Standard | None:
    """The publication, in the version the table of names was written for;
    None where that version (or the table) is not installed. A newer edition
    installed beside it is read by nothing until a table is written for it."""
    table = names()
    if table is None:
        return None
    version = str((table.document.get("written_for") or {}).get(STANDARD) or "")
    return registry.find(STANDARD, version) if version else None


@dataclass(frozen=True)
class Row:
    """One row of the publication's tables."""

    key: str
    table: str
    section: str
    family: str  # as the table names it
    parameters: str  # the row's own cell, for a quantum-vulnerable row
    minimum: int | None  # the classical strength the row begins at
    deprecated_after: int | None
    disallowed_after: int | None
    post_quantum: bool


@registry.cached
def _rows() -> dict[str, Row]:
    read = standard()
    if read is None:
        return {}
    out: dict[str, Row] = {}
    for post_quantum, listed in (
        (False, read.document.get("quantum_vulnerable") or []),
        (True, read.document.get("post_quantum") or []),
    ):
        for row in listed:
            key = str(row.get("key") or "")
            if not key or key in out:
                raise InventoryError(f"{read.path.name}: a row without a key of its own: {key!r}")
            dates = (row.get("deprecated_after"), row.get("disallowed_after"))
            if not post_quantum and not all(isinstance(d, int) for d in dates):
                raise InventoryError(f"{read.path.name}: {key} has no transition dates")
            out[key] = Row(
                key=key,
                table=str(row.get("table") or ""),
                section=str(row.get("section") or ""),
                family=str(row.get("family") or ""),
                parameters=str(row.get("parameters") or ""),
                minimum=row.get("min_strength_bits") if not post_quantum else None,
                deprecated_after=dates[0] if not post_quantum else None,
                disallowed_after=dates[1] if not post_quantum else None,
                post_quantum=post_quantum,
            )
    return out


@registry.cached
def _table() -> dict[str, Any]:
    """The table of names, held to the publication: every family names a row
    the publication has or says why it has none, and every part of every
    name is a family of the table."""
    read = names()
    if read is None or standard() is None:
        return {}
    document = read.document
    rows = _rows()
    families = document.get("families") or {}
    for key, family in families.items():
        row = family.get("row")
        if row is None:
            if not str(family.get("why") or "").strip():
                raise InventoryError(f"{read.path.name}: {key} has no row and does not say why")
        elif row not in rows:
            raise InventoryError(f"{read.path.name}: {key} names the row {row!r}, which is not one")
        sized = family.get("sized")
        if sized is not None and sized not in (document.get("strength") or {}).get("by_size", {}):
            raise InventoryError(
                f"{read.path.name}: {key} is sized by {sized!r}, which is no table"
            )
    for where, listed in _lists(document):
        for entry in listed:
            parts = entry.get("parts")
            if not isinstance(parts, list) or not parts:
                raise InventoryError(
                    f"{read.path.name}: {where}: {entry.get('name')!r} has no part"
                )
            for part in parts:
                if part.get("family") not in families:
                    raise InventoryError(
                        f"{read.path.name}: {where}: {entry.get('name')!r} names the family "
                        f"{part.get('family')!r}, which is not one"
                    )
    return document


def _lists(document: dict[str, Any]) -> list[tuple[str, list[dict[str, Any]]]]:
    tls = document.get("tls") or {}
    suites = tls.get("key_exchange_of_cipher_suite") or {}
    ssh = document.get("ssh") or {}
    return [
        ("tls.groups", list(tls.get("groups") or [])),
        ("tls.key_exchange_of_cipher_suite", list(suites.get("prefixes") or [])),
        (
            "tls.key_exchange_of_cipher_suite",
            [suites["otherwise"]] if suites.get("otherwise") else [],
        ),
        ("public_keys", list(document.get("public_keys") or [])),
        ("signature_algorithms", list(document.get("signature_algorithms") or [])),
        ("jwt_algs", list(document.get("jwt_algs") or [])),
        ("ssh.key_exchange", list(ssh.get("key_exchange") or [])),
        ("ssh.host_keys", list(ssh.get("host_keys") or [])),
    ]


def available() -> bool:
    """Whether both files are installed: without them an inventory is still
    kept, and nothing in it is judged."""
    return bool(_table())


# ── what the TLS probe offers, and how a name is found ───────────────────────


def tls_offers() -> dict[str, tuple[int, ...]]:
    """The groups each of the two handshake starts names, by code point
    (``post_quantum`` and ``classical``): from the table, so that a new group
    is offered without a change here."""
    offers = (_table().get("tls") or {}).get("offers") or {}
    return {
        key: tuple(int(code) for code in offers.get(key) or [])
        for key in ("post_quantum", "classical")
    }


def tls_group_name(code: int) -> str:
    """The registry's name of a TLS group, or its code point written out."""
    for entry in (_table().get("tls") or {}).get("groups") or []:
        if entry.get("code") == code:
            return str(entry["name"])
    return f"group 0x{code:04x}"


def cipher_suite_key_exchange(cipher: str) -> str:
    """The kind of key exchange of a TLS 1.2 cipher suite, by OpenSSL's name
    for the suite ("ECDHE", "RSA key transport"); "" where the table has no
    kind for it."""
    found = _suite(cipher)
    return str(found.get("shown") or "") if found else ""


def _suite(cipher: str) -> dict[str, Any] | None:
    suites = (_table().get("tls") or {}).get("key_exchange_of_cipher_suite") or {}
    if not cipher or not suites:
        return None
    if any(cipher.startswith(str(p)) for p in suites.get("not_read") or []):
        return None
    for rule in suites.get("prefixes") or []:
        if cipher.startswith(str(rule.get("prefix"))):
            return dict(rule)
    otherwise = suites.get("otherwise")
    return dict(otherwise) if otherwise else None


def is_ssh_algorithm(name: str) -> bool:
    """False for the markers an SSH server puts in its key-exchange list that
    are not methods (``ext-info-s``, the strict-kex marker)."""
    return name not in ((_table().get("ssh") or {}).get("not_algorithms") or [])


def _by(listed: Iterable[dict[str, Any]], **wanted: Any) -> dict[str, Any] | None:
    for entry in listed:
        if all(entry.get(k) == v for k, v in wanted.items()):
            return entry
    return None


def _find(entry: dict[str, Any]) -> dict[str, Any] | None:
    """The line of the table of names an inventory entry is."""
    table = _table()
    usage, name = entry.get("usage"), str(entry.get("name") or "")
    if usage == TLS_KEY_EXCHANGE:
        if entry.get("cipher"):
            return _suite(str(entry["cipher"]))
        groups = (table.get("tls") or {}).get("groups") or []
        if isinstance(entry.get("code"), int):
            return _by(groups, code=entry["code"])
        return _by(groups, name=name)
    if usage in (CERTIFICATE_KEY, APP_SIGNING_KEY):
        listed = table.get("public_keys") or []
    elif usage in (CERTIFICATE_SIGNATURE, APP_CERTIFICATE_SIGNATURE):
        listed = table.get("signature_algorithms") or []
    elif usage == TOKEN_SIGNATURE:
        listed = table.get("jwt_algs") or []
        return _by(listed, name="none" if name.lower() == "none" else name)
    elif usage == SSH_KEY_EXCHANGE:
        return _by((table.get("ssh") or {}).get("key_exchange") or [], name=name)
    elif usage == SSH_HOST_KEY:
        ssh = table.get("ssh") or {}
        for suffix in ssh.get("host_key_suffixes") or []:
            # A certificate over a host key is signed with the key's own kind.
            name = name.removesuffix(str(suffix))
        return _by(ssh.get("host_keys") or [], name=name)
    else:
        return None
    if entry.get("oid"):
        by_oid = _by(listed, oid=str(entry["oid"]))
        if by_oid is not None:
            return by_oid
    return _by(listed, name=name)


# ── what the tables say of one ───────────────────────────────────────────────


@dataclass(frozen=True)
class Part:
    """One family an algorithm is made of, and its row."""

    family: str
    name: str
    name_id: str
    status: str  # QUANTUM_VULNERABLE, BELOW_TABLE, POST_QUANTUM or NOT_LISTED
    row: Row | None
    # The classical security strength read for it, in bits; None: not sized.
    strength: int | None = None
    parameter_set: str = ""
    why: str = ""
    why_id: str = ""


@dataclass(frozen=True)
class Judgement:
    status: str
    parts: tuple[Part, ...] = field(default=())


def _strength(sized: str | None, bits: int | None) -> int | None:
    """The strength of a key of ``bits`` in the family sized by ``sized``,
    by the table of sizes; 0 for one below its first row."""
    if not sized or not bits:
        return None
    steps = ((_table().get("strength") or {}).get("by_size") or {}).get(sized) or []
    strength = 0
    for size, bits_of_strength in steps:
        if bits >= int(size):
            strength = int(bits_of_strength)
    return strength


def _part(spec: dict[str, Any], bits: int | None) -> Part:
    family = (_table().get("families") or {})[spec["family"]]
    row = _rows().get(str(family.get("row"))) if family.get("row") else None
    strength = spec.get("strength_bits")
    if not isinstance(strength, int):
        sized = spec.get("sized") or family.get("sized")
        strength = _strength(sized, spec.get("bits") or bits)
    if row is None:
        status = NOT_LISTED
    elif row.post_quantum:
        status = POST_QUANTUM
    elif strength is not None and row.minimum is not None and strength < row.minimum:
        status = BELOW_TABLE
    else:
        status = QUANTUM_VULNERABLE
    return Part(
        family=str(spec["family"]),
        name=str(family.get("name") or spec["family"]),
        name_id=str(family.get("name_id") or family.get("name") or spec["family"]),
        status=status,
        row=row,
        strength=strength,
        parameter_set=str(spec.get("parameter_set") or ""),
        why=str(family.get("why") or ""),
        why_id=str(family.get("why_id") or family.get("why") or ""),
    )


def judge(entry: dict[str, Any]) -> Judgement:
    """What the tables say of one entry of an inventory. An entry of several
    parts is HYBRID where one of them is post-quantum, and otherwise says
    that no part is in the post-quantum tables; each part keeps its own row
    either way."""
    found = _find(entry)
    if found is None:
        return Judgement(NOT_RECOGNISED)
    bits = entry.get("bits") if isinstance(entry.get("bits"), int) else None
    parts = tuple(_part(spec, bits) for spec in found["parts"])
    if len(parts) == 1:
        return Judgement(parts[0].status, parts)
    if any(part.status == POST_QUANTUM for part in parts):
        return Judgement(HYBRID, parts)
    return Judgement(COMBINED_UNLISTED, parts)


# ── what a check writes down ─────────────────────────────────────────────────


def _short(value: object, limit: int) -> str:
    text = " ".join(str(value or "").split())
    return text[:limit]


class Notebook:
    """What the checks of one run read of the target's cryptography, by the
    check that read it. A check adds an entry for each algorithm it saw and a
    note for each thing it asked and could not read; the run keeps both with
    the scan."""

    def __init__(self) -> None:
        self._entries: dict[str, list[dict[str, Any]]] = {}
        self._not_read: dict[str, list[dict[str, Any]]] = {}

    def add(
        self,
        stage: str,
        usage: str,
        name: str,
        *,
        at: str,
        seen: str,
        detail: str = "",
        bits: int | None = None,
        code: int | None = None,
        oid: str = "",
        cipher: str = "",
    ) -> None:
        if usage not in USAGES or seen not in SEEN:
            raise ValueError(f"not a usage or a way of seeing: {usage!r}, {seen!r}")
        entry: dict[str, Any] = {
            "usage": usage,
            "name": _short(name, MAX_NAME),
            "at": _short(at, MAX_DETAIL),
            "seen": seen,
        }
        if detail:
            entry["detail"] = _short(detail, MAX_DETAIL)
        if isinstance(bits, int) and bits > 0:
            entry["bits"] = bits
        if isinstance(code, int):
            entry["code"] = code
        if oid:
            entry["oid"] = _short(oid, 64)
        if cipher:
            entry["cipher"] = _short(cipher, 80)
        held = self._entries.setdefault(str(stage), [])
        if entry not in held and len(held) < MAX_ENTRIES:
            held.append(entry)

    def note(self, stage: str, what: str, *, at: str, detail: str = "") -> None:
        if what not in NOT_READ:
            raise ValueError(f"not something a report has words for: {what!r}")
        note = {"what": what, "at": _short(at, MAX_DETAIL)}
        if detail:
            note["detail"] = _short(detail, MAX_DETAIL)
        held = self._not_read.setdefault(str(stage), [])
        if note not in held and len(held) < MAX_ENTRIES:
            held.append(note)

    def of(self, stage: str) -> dict[str, Any] | None:
        """What ``stage`` read, as it is kept with the scan; None: nothing."""
        entries = self._entries.get(str(stage)) or []
        not_read = self._not_read.get(str(stage)) or []
        if not entries and not not_read:
            return None
        return {"entries": list(entries), "not_read": list(not_read)}


def app_entries(report: dict[str, Any] | None, package: str) -> list[dict[str, Any]]:
    """The inventory of an app's signing, from what its analysis keeps of the
    signing certificates (``ApkAnalysis.report["signing"]``,
    app/apk/signing.py): each certificate's key and, where the analysis
    recorded it, the algorithm the certificate is signed with."""
    signing = (report or {}).get("signing")
    if not isinstance(signing, dict):
        return []
    out: list[dict[str, Any]] = []
    for cert in signing.get("certificates") or []:
        if not isinstance(cert, dict) or not cert.get("key_type"):
            continue
        subject = _short(cert.get("subject"), MAX_DETAIL)
        key: dict[str, Any] = {
            "usage": APP_SIGNING_KEY,
            "name": _short(cert["key_type"], MAX_NAME),
            "at": _short(package, MAX_DETAIL),
            "seen": SIGNING_CERTIFICATE,
            "detail": subject,
        }
        if isinstance(cert.get("key_bits"), int) and cert["key_bits"] > 0:
            key["bits"] = cert["key_bits"]
        if cert.get("key_oid"):
            key["oid"] = _short(cert["key_oid"], 64)
        out.append(key)
        if cert.get("signature_algorithm"):
            signed = {
                "usage": APP_CERTIFICATE_SIGNATURE,
                "name": _short(cert["signature_algorithm"], MAX_NAME),
                "at": key["at"],
                "seen": SIGNING_CERTIFICATE,
                "detail": subject,
            }
            if cert.get("signature_algorithm_oid"):
                signed["oid"] = _short(cert["signature_algorithm_oid"], 64)
            out.append(signed)
    return out


# ── for a report ─────────────────────────────────────────────────────────────

# How far back a target's scans are read for the newest inventory of each
# check: a narrow scan since (a retest round, a Quick scan) did not look.
MAX_SCANS_BACK = 40


def _valid(kept: object) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """What a scan kept, as far as it has the shape this module writes: a
    row read back from the database is data, not something to trust."""
    if not isinstance(kept, dict):
        return [], []
    entries = [
        e
        for e in kept.get("entries") or []
        if isinstance(e, dict) and e.get("usage") in USAGES and isinstance(e.get("name"), str)
    ]
    notes = [
        n for n in kept.get("not_read") or [] if isinstance(n, dict) and n.get("what") in NOT_READ
    ]
    return entries[:MAX_ENTRIES], notes[:MAX_ENTRIES]


def _judged(entry: dict[str, Any]) -> dict[str, Any]:
    judgement = judge(entry)
    return {
        "usage": entry["usage"],
        "name": str(entry.get("name") or ""),
        "at": str(entry.get("at") or ""),
        "seen": str(entry.get("seen") or ""),
        "detail": str(entry.get("detail") or ""),
        "bits": entry.get("bits") if isinstance(entry.get("bits"), int) else None,
        "status": judgement.status,
        "parts": [
            {
                "family": part.family,
                "name": part.name,
                "name_id": part.name_id,
                "status": part.status,
                "table": part.row.table if part.row else "",
                "row": part.row.family if part.row else "",
                "parameters": part.row.parameters if part.row else "",
                "minimum": part.row.minimum if part.row else None,
                "strength": part.strength,
                "parameter_set": part.parameter_set,
                "deprecated_after": part.row.deprecated_after if part.row else None,
                "disallowed_after": part.row.disallowed_after if part.row else None,
                "why": part.why,
                "why_id": part.why_id,
            }
            for part in judgement.parts
        ],
    }


def for_report(db: Any, targets: Sequence[Any]) -> dict[str, Any] | None:
    """The inventory of a report's targets, each entry with what the tables
    say of it: per target, per check the newest completed scan that kept one
    (a later scan that did not run the check says nothing of it), and the
    newest analysis of each app. None where nothing was read of any target:
    a report then has no such section."""
    from sqlalchemy import select
    from sqlalchemy.orm import load_only

    from app.enums import ScanStatus
    from app.models import ApkAnalysis, Scan

    per_target: list[dict[str, Any]] = []
    for target in targets:
        entries: list[dict[str, Any]] = []
        notes: list[dict[str, Any]] = []
        read_by: list[dict[str, Any]] = []
        scans = db.scalars(
            select(Scan)
            .where(Scan.target_id == target.id, Scan.status == ScanStatus.COMPLETED)
            .options(load_only(Scan.id, Scan.engines, Scan.finished_at, Scan.created_at))
            .order_by(Scan.finished_at.desc().nulls_last(), Scan.created_at.desc())
            .limit(MAX_SCANS_BACK)
        ).all()
        taken: set[str] = set()
        for scan in scans:
            engines = scan.engines if isinstance(scan.engines, dict) else {}
            for stage, coverage in engines.items():
                if stage in taken or not isinstance(coverage, dict) or KEPT_UNDER not in coverage:
                    continue
                taken.add(stage)
                found, missed = _valid(coverage[KEPT_UNDER])
                entries += found
                notes += missed
                when = scan.finished_at or scan.created_at
                read_by.append(
                    {
                        "check": str(stage),
                        "scan_id": str(scan.id),
                        "at": when.isoformat() if when else None,
                    }
                )
        apps: dict[str, Any] = {}
        analyses = db.scalars(
            select(ApkAnalysis)
            .where(ApkAnalysis.target_id == target.id)
            .order_by(ApkAnalysis.created_at.desc())
            .limit(MAX_SCANS_BACK)
        ).all()
        for analysis in analyses:
            if analysis.package in apps:
                continue
            apps[analysis.package] = analysis
            found = app_entries(analysis.report, analysis.package)
            if found:
                entries += found
                read_by.append(
                    {
                        "check": "apk_signing",
                        "analysis_id": str(analysis.id),
                        "at": analysis.created_at.isoformat() if analysis.created_at else None,
                    }
                )
        if not entries and not notes:
            continue
        order = {usage: n for n, usage in enumerate(USAGES)}
        judged = sorted((_judged(e) for e in entries), key=lambda e: (order[e["usage"]], e["at"]))
        per_target.append(
            {
                "target_id": str(target.id),
                "hostname": target.hostname,
                "entries": judged,
                "not_read": [
                    {
                        "what": str(n["what"]),
                        "at": str(n.get("at") or ""),
                        "detail": str(n.get("detail") or ""),
                    }
                    for n in notes
                ],
                "read_by": read_by,
                "usages": sorted({e["usage"] for e in judged}, key=order.__getitem__),
            }
        )
    if not per_target:
        return None
    read = standard()
    counts = {status: 0 for status in STATUSES}
    for target in per_target:
        for entry in target["entries"]:
            counts[entry["status"]] += 1
    said = (read.document.get("said") or {}) if read else {}
    terms = (read.document.get("terms") or {}) if read else {}
    earlier = said.get("earlier_for_key_establishment") or {}
    return {
        "standard": (
            {
                "id": read.id,
                "version": read.version,
                "title": read.title,
                "title_id": str(read.document.get("standard_id") or read.title),
                "short": str(read.document.get("short") or read.title),
                "source": read.published_at,
            }
            if read
            else None
        ),
        # The publication's own words for the two terms and for the rule
        # every row of Tables 2 and 4 follows, quoted, never translated.
        "quoted": {
            "deprecated": str(terms.get("deprecated") or ""),
            "disallowed": str(terms.get("disallowed") or ""),
            "terms_section": str(terms.get("section") or ""),
            "all_quantum_vulnerable": str(
                (said.get("all_quantum_vulnerable") or {}).get("says") or ""
            ),
            "all_quantum_vulnerable_section": str(
                (said.get("all_quantum_vulnerable") or {}).get("section") or ""
            ),
            # Why a key exchange may be moved before the dates: "harvest now,
            # decrypt later".
            "earlier_for_key_establishment": str(earlier.get("says") or ""),
            "earlier_for_key_establishment_section": str(earlier.get("section") or ""),
        },
        "targets": per_target,
        "counts": counts,
        "total": sum(counts.values()),
    }


def manifest_entries() -> list[dict[str, Any]]:
    """The publication and the table of names as a report's manifest names
    them (app/mappings.py)."""
    out: list[dict[str, Any]] = []
    read = standard()
    if read is not None:
        out.append(
            {
                "standard": read.id,
                "version": read.version,
                "title": read.title,
                "source": read.published_at,
                "retrieved": read.retrieved,
                "file": read.file,
                "sha256": read.sha256,
            }
        )
    table = names()
    if table is not None:
        out.append(
            {
                "standard": table.id,
                "version": table.version,
                "title": table.title,
                "source": table.source,
                "file": table.file,
                "sha256": table.sha256,
            }
        )
    return out
