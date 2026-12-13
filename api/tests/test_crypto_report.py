"""The cryptographic inventory in a report (app/crypto_inventory.py,
app/reporting/crypto_text.py): per target, what the checks of its newest
completed scans and the newest analysis of each of its apps saw, with what
NIST IR 8547 says of each; in both languages and in both the PDF's page and
the Word report; said to be for migration planning and not a rating, with
what was asked and not read and what was not looked at. Nothing of it where
nothing was read, nothing of it in a figure of the report, and nothing of it
in the JSON export, whose schema has no place for it yet."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from app import crypto_inventory as ci
from app.enums import ScanStatus
from app.models import ApkAnalysis
from app.reporting import crypto_text, firm_text, i18n, machine
from app.reporting import html as html_r
from app.reporting.i18n import t
from app.reporting.theme import CRYPTO_STATUS
from tests import export_check
from tests.test_docx_parity import _both, _in_both
from tests.test_report_firm import LANGS, _dataset, _scan, scene  # noqa: F401  (a fixture)

HOST = "api.example.test"
RSA = "1.2.840.113549.1.1.1"
SHA256_RSA = "1.2.840.113549.1.1.11"
# An error a probe met: kept with the scan, never printed in a report.
ERROR = "connection reset by 10.9.8.7"


def _kept(entries: list[dict], not_read: list[dict] | None = None, **coverage) -> dict:
    """A check's entry in ``Scan.engines`` with what it read for the inventory."""
    return {
        "requests": 4,
        "complete": True,
        **coverage,
        ci.KEPT_UNDER: {"entries": entries, "not_read": not_read or []},
    }


def _entry(usage: str, name: str, at: str, seen: str, **more) -> dict:
    return {"usage": usage, "name": name, "at": at, "seen": seen, **more}


def _certificate(key_type: str, bits: int, signed: str = "", subject: str = "CN=Example") -> dict:
    cert = {"key_type": key_type, "key_bits": bits, "subject": subject}
    if key_type == "RSA":
        cert["key_oid"] = RSA
    if signed:
        cert.update(signature_algorithm=signed, signature_algorithm_oid=SHA256_RSA)
    return cert


def _analysis(db, target, by, package: str, certs: list[dict], hours_ago: int) -> ApkAnalysis:
    row = ApkAnalysis(
        project_id=target.project_id,
        target_id=target.id,
        filename="app.apk",
        sha256="0" * 64,
        package=package,
        uploaded_by=by.id,
        report={"signing": {"scheme_versions": [2], "certificates": certs}},
        created_at=datetime.now(UTC) - timedelta(hours=hours_ago),
    )
    db.add(row)
    db.commit()
    return row


@pytest.fixture
def inventoried(db, scene):  # noqa: F811
    """The project of ``scene`` with scans and app analyses that read its
    target's cryptography: an older scan that ran the services check and the
    TLS check, a newer one that ran the TLS and session checks, a newest one
    that ran neither, a failed one after all of them, and two analyses of one
    app. Returns (lead, target, the older scan, the newer scan, the newest
    analysis)."""
    lead, target = scene
    tls = f"{HOST}:443"
    older = _scan(
        db,
        target,
        lead,
        hours_ago=30,
        test_classes=["tls_certificate", "network_services"],
        engines={
            "tls_certificate": _kept(
                [
                    _entry(
                        ci.TLS_KEY_EXCHANGE,
                        "secp256r1",
                        tls,
                        ci.OFFERED_CLASSICAL,
                        code=23,
                        detail="TLS 1.3",
                    )
                ]
            ),
            "network_services": _kept(
                [
                    _entry(
                        ci.SSH_KEY_EXCHANGE,
                        "mlkem768x25519-sha256",
                        f"{HOST}:22",
                        ci.SERVER_OFFERS,
                        detail="OpenSSH_10.0",
                    ),
                    _entry(
                        ci.SSH_HOST_KEY,
                        "ssh-rsa",
                        f"{HOST}:22",
                        ci.SERVER_OFFERS,
                        detail="OpenSSH_10.0",
                    ),
                ],
                [{"what": ci.SSH_WAITS, "at": f"{HOST}:2222", "detail": "waits"}],
            ),
        },
    )
    newer = _scan(
        db,
        target,
        lead,
        hours_ago=5,
        test_classes=["tls_certificate", "session_management"],
        engines={
            "tls_certificate": _kept(
                [
                    _entry(
                        ci.TLS_KEY_EXCHANGE,
                        "X25519MLKEM768",
                        tls,
                        ci.OFFERED_POST_QUANTUM,
                        code=0x11EC,
                        detail="TLS 1.3",
                    ),
                    _entry(
                        ci.CERTIFICATE_KEY,
                        "RSA",
                        tls,
                        ci.SERVER_CERTIFICATE,
                        bits=2048,
                        oid=RSA,
                        detail=f"CN={HOST}",
                    ),
                    _entry(
                        ci.CERTIFICATE_SIGNATURE,
                        "sha256WithRSAEncryption",
                        tls,
                        ci.SERVER_CERTIFICATE,
                        oid=SHA256_RSA,
                        detail=f"CN={HOST}",
                    ),
                ],
                [
                    {"what": ci.CHAIN_NOT_SENT, "at": tls},
                    {"what": ci.GROUP_NOT_ASKED, "at": tls, "detail": ERROR},
                ],
            ),
            "session_management": _kept(
                [
                    _entry(
                        ci.TOKEN_SIGNATURE,
                        "RS256",
                        f"https://{HOST}/login",
                        ci.SESSION_TOKEN,
                        detail="API",
                    )
                ]
            ),
        },
    )
    # A narrow scan since, which did not look: it does not erase what the
    # others read.
    _scan(db, target, lead, hours_ago=1)
    # A scan that did not finish is not read, however recent.
    _scan(
        db,
        target,
        lead,
        hours_ago=0,
        status=ScanStatus.FAILED,
        test_classes=["tls_certificate"],
        engines={
            "tls_certificate": _kept(
                [_entry(ci.TLS_KEY_EXCHANGE, "ffdhe2048", tls, ci.OFFERED_CLASSICAL, code=256)]
            )
        },
    )
    _analysis(db, target, lead, "com.example.app", [_certificate("EC", 256)], hours_ago=50)
    app = _analysis(
        db,
        target,
        lead,
        "com.example.app",
        [_certificate("RSA", 1024, "sha256WithRSAEncryption")],
        hours_ago=2,
    )
    return lead, target, older, newer, app


def test_a_report_lists_what_the_newest_scan_of_each_check_and_of_each_app_read(
    db, inventoried
) -> None:
    lead, target, older, newer, app = inventoried
    data = _dataset(db, target.project_id)
    held = data["crypto_inventory"]
    (row,) = held["targets"]
    assert row["hostname"] == HOST
    listed = [(e["usage"], e["name"], e["status"]) for e in row["entries"]]
    assert listed == [
        (ci.TLS_KEY_EXCHANGE, "X25519MLKEM768", ci.HYBRID),
        (ci.CERTIFICATE_KEY, "RSA", ci.QUANTUM_VULNERABLE),
        (ci.CERTIFICATE_SIGNATURE, "sha256WithRSAEncryption", ci.QUANTUM_VULNERABLE),
        (ci.TOKEN_SIGNATURE, "RS256", ci.QUANTUM_VULNERABLE),
        (ci.SSH_KEY_EXCHANGE, "mlkem768x25519-sha256", ci.HYBRID),
        (ci.SSH_HOST_KEY, "ssh-rsa", ci.QUANTUM_VULNERABLE),
        # A 1024-bit RSA key is below the row's 112 bits of strength.
        (ci.APP_SIGNING_KEY, "RSA", ci.BELOW_TABLE),
        (ci.APP_CERTIFICATE_SIGNATURE, "sha256WithRSAEncryption", ci.QUANTUM_VULNERABLE),
    ]
    # The older scan's TLS group gave way to the newer scan's; the failed
    # scan and the older analysis of the app are not read.
    names = {e["name"] for e in row["entries"]}
    assert not names & {"secp256r1", "ffdhe2048", "EC"}
    assert sorted(n["what"] for n in row["not_read"]) == sorted(
        [ci.CHAIN_NOT_SENT, ci.GROUP_NOT_ASKED, ci.SSH_WAITS]
    )
    read_by = {(s["check"], s.get("scan_id") or s.get("analysis_id")) for s in row["read_by"]}
    assert read_by == {
        ("tls_certificate", str(newer.id)),
        ("session_management", str(newer.id)),
        ("network_services", str(older.id)),
        ("apk_signing", str(app.id)),
    }
    assert row["usages"] == list(ci.USAGES)
    assert held["counts"][ci.QUANTUM_VULNERABLE] == 5
    assert held["counts"][ci.HYBRID] == 2
    assert held["counts"][ci.BELOW_TABLE] == 1
    assert held["total"] == 8
    # Each quantum-vulnerable part carries the two dates of its row.
    rsa = row["entries"][1]["parts"][0]
    assert (rsa["table"], rsa["deprecated_after"], rsa["disallowed_after"]) == (
        "Table 2",
        2030,
        2035,
    )
    assert rsa["strength"] == 112
    assert held["standard"]["id"] == ci.STANDARD
    assert held["quoted"]["deprecated"].startswith("Deprecated means")


def test_the_inventory_changes_no_figure_and_names_what_it_was_read_against(
    db,
    scene,  # noqa: F811
) -> None:
    lead, target = scene
    before = _dataset(db, target.project_id)
    assert before["crypto_inventory"] is None
    named = {e["standard"] for e in before["standards"]}
    assert not named & {ci.STANDARD, ci.NAMES}
    _scan(
        db,
        target,
        lead,
        test_classes=["tls_certificate"],
        engines={
            "tls_certificate": _kept(
                [
                    _entry(
                        ci.CERTIFICATE_KEY,
                        "RSA",
                        f"{HOST}:443",
                        ci.SERVER_CERTIFICATE,
                        bits=2048,
                        oid=RSA,
                    )
                ]
            )
        },
    )
    after = _dataset(db, target.project_id)
    assert after["crypto_inventory"]["total"] == 1
    # Not a finding, not in the rating, not in a count.
    assert after["stats"] == before["stats"]
    assert [f["ref"] for f in after["findings"]] == [f["ref"] for f in before["findings"]]
    # The manifest names the publication and this product's table of names,
    # each with the file and digest it was read from, and says what each was
    # used for in both languages.
    manifest = {e["standard"]: e for e in after["standards"]}
    for standard, file in (
        (ci.STANDARD, "app/standards/nist_ir_8547_2026.json"),
        (ci.NAMES, "app/standards/riftscope_crypto_names.json"),
    ):
        assert manifest[standard]["file"] == file
        assert len(manifest[standard]["sha256"]) == 64
        for lang in LANGS:
            assert firm_text.STRINGS[f"std.note.{standard}"][lang].strip()
    assert manifest[ci.STANDARD]["version"] == "2026"
    # The JSON export is left as its schema describes it: no inventory, and
    # the manifest's two entries, which that schema already allows.
    exported = json.loads(machine.json_bytes(export_check.whole(after)))
    assert "crypto_inventory" not in exported
    assert export_check.problems(exported) == []
    assert {ci.STANDARD, ci.NAMES} <= {e["standard"] for e in exported["standards"]}


@pytest.mark.parametrize("lang", LANGS)
def test_both_formats_print_the_inventory_and_say_it_is_not_a_rating(db, inventoried, lang) -> None:
    lead, target, *_ = inventoried
    data = _dataset(db, target.project_id, lang)
    said = crypto_text.section(data, lang)
    assert said is not None
    i18n.forget_missed()
    rows = said["targets"][0]["rows"]
    expected = [
        t(lang, "sec.crypto"),
        *said["intro"],
        *said["head"],
        said["not_looked_at"],
        said["targets"][0]["read_by"],
        t(lang, "crypto.not_read"),
        *(note["what"] for note in said["targets"][0]["not_read"]),
        *(row["algorithm"] for row in rows),
        *(row["status_text"] for row in rows),
        *(row["says"] for row in rows),
        *(row["seen"] for row in rows),
    ]
    _in_both(data, expected, lang)
    page, word = _both(data, lang)
    assert i18n.missed() == frozenset()
    # Said plainly, in the report's own words.
    plainly = {"en": "not a vulnerability rating", "id": "bukan penilaian kerentanan"}[lang]
    assert plainly in page and plainly in word
    # The publication's dates, and its words quoted as it wrote them.
    dates = {
        "en": ("deprecated after 2030", "disallowed after 2035"),
        "id": ("usang setelah 2030", "tidak diizinkan setelah 2035"),
    }[lang]
    for text in dates:
        assert text in page and text in word
    for quote in ("Deprecated means", "Disallowed means", "harvest now, decrypt later"):
        assert quote.lower() in page and quote.lower() in word
    # A probe's own account of an error stays with the scan.
    assert ERROR.lower() not in page and ERROR.lower() not in word
    # The SSH server that waits for the client's line is named, with why.
    waits = t(lang, f"crypto.not_read.{ci.SSH_WAITS}").lower()
    assert waits in page and waits in word


def test_a_report_with_nothing_read_has_no_such_section(db, scene) -> None:  # noqa: F811
    lead, target = scene
    _scan(db, target, lead)
    data = _dataset(db, target.project_id)
    assert data["crypto_inventory"] is None
    assert crypto_text.section(data, "en") is None
    page, word = _both(data)
    for text in (t("en", "sec.crypto"), "nist ir 8547"):
        assert text.lower() not in page
        assert text.lower() not in word


# ── the words, without a database ────────────────────────────────────────────


def test_every_word_of_the_inventory_has_a_sentence_in_both_languages() -> None:
    for family, codes in (
        ("crypto.usage", ci.USAGES),
        ("crypto.seen", ci.SEEN),
        ("crypto.status", ci.STATUSES),
        ("crypto.count", ci.STATUSES),
        ("crypto.not_read", ci.NOT_READ),
    ):
        for code in codes:
            entry = crypto_text.STRINGS[f"{family}.{code}"]
            assert entry["en"].strip() and entry["id"].strip(), f"{family}.{code}"
    # The section's strings are the report's: none of them shadows another.
    for key, entry in crypto_text.STRINGS.items():
        assert i18n._STRINGS[key] is entry, key
    # Each of what the tables say has its colour beside its words.
    assert set(CRYPTO_STATUS) == set(ci.STATUSES)


def _held(entries: list[dict], not_read: list[dict], *, standard: bool = True) -> dict:
    """A dataset with an inventory as app/crypto_inventory.py leaves it."""
    judged = [ci._judged(e) for e in entries]
    counts = {status: 0 for status in ci.STATUSES}
    for e in judged:
        counts[e["status"]] += 1
    return {
        "crypto_inventory": {
            "standard": {"id": ci.STANDARD, "title": "NIST IR 8547", "short": "IR 8547"}
            if standard
            else None,
            "quoted": {},
            "targets": [
                {
                    "hostname": HOST,
                    "entries": judged,
                    "not_read": not_read,
                    "read_by": [
                        {"check": "tls_certificate", "at": "2026-12-01T10:00:00+00:00"},
                        {"check": "brand_new_check", "at": None},
                    ],
                }
            ],
            "counts": counts,
            "total": len(judged),
        }
    }


def test_a_name_not_recognised_is_said_to_be_not_judged() -> None:
    data = _held(
        [_entry(ci.SSH_HOST_KEY, "ssh-made-up@example.test", f"{HOST}:22", ci.SERVER_OFFERS)],
        [],
    )
    for lang in LANGS:
        (row,) = crypto_text.section(data, lang)["targets"][0]["rows"]
        assert row["status"] == ci.NOT_RECOGNISED
        assert row["says"] == t(lang, "crypto.not_recognised_text")


def test_what_was_not_read_prints_what_was_read_and_never_an_error() -> None:
    data = _held(
        [],
        [
            {"what": ci.NO_POST_QUANTUM_GROUP, "at": f"{HOST}:443", "detail": "X25519MLKEM768"},
            {"what": ci.GROUP_NOT_ASKED, "at": f"{HOST}:443", "detail": ERROR},
            {"what": ci.SSH_NOT_READ, "at": f"{HOST}:22", "detail": ERROR},
        ],
    )
    said = crypto_text.section(data, "en")
    lines = [note["what"] for note in said["targets"][0]["not_read"]]
    assert "X25519MLKEM768" in lines[0]
    assert lines[1] == t("en", f"crypto.not_read.{ci.GROUP_NOT_ASKED}")
    assert lines[2] == t("en", f"crypto.not_read.{ci.SSH_NOT_READ}")
    assert not any(ERROR in line for line in lines)
    # A check the words do not know yet is still named, with its day.
    read_by = said["targets"][0]["read_by"]
    assert "2026-12-01" in read_by and "brand_new_check" in read_by
    # A target with only what was not read has no table of algorithms.
    assert said["targets"][0]["rows"] == [] and said["total"] == 0
    assert "brand_new_check" in html_r._crypto_inventory(data, "en", "H")


def test_without_the_publication_the_section_says_nothing_was_judged() -> None:
    data = _held(
        [_entry(ci.CERTIFICATE_KEY, "RSA", f"{HOST}:443", ci.SERVER_CERTIFICATE, bits=2048)],
        [],
        standard=False,
    )
    for lang in LANGS:
        said = crypto_text.section(data, lang)
        assert t(lang, "crypto.no_standard") in said["intro"]
        # Nothing is quoted from a publication that is not there.
        assert t(lang, "crypto.quoted") not in said["intro"]
