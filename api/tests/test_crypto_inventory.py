"""The cryptographic inventory's two tables and what is read off them
(app/crypto_inventory.py): NIST IR 8547's rows as the registry holds them,
this product's table of names, and the judgement of one algorithm.

Nothing here connects anywhere: the probes that fill an inventory have their
own tests (test_tls_groups.py, test_ssh_algorithms.py).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from app import crypto_inventory as ci
from app import standards_registry as registry

STANDARDS = Path(registry.__file__).parent / "standards"


def _document(name: str) -> dict[str, Any]:
    return json.loads((STANDARDS / name).read_text(encoding="utf-8"))


def _write(directory: Path, name: str, document: dict[str, Any]) -> None:
    (directory / name).write_text(
        json.dumps(document, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )


# ── the publication, as the registry holds it ────────────────────────────────


def test_the_publication_is_in_the_registry_with_where_it_was_read() -> None:
    read = ci.standard()
    assert read is not None
    assert (read.id, read.version, read.kind) == ("nist_ir_8547", "2026", "catalogue")
    assert read.source == "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf"
    assert read.document["source_sha256"] == (
        "3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280"
    )
    assert read.retrieved == "2026-12-12"


def test_every_quantum_vulnerable_row_has_the_two_dates_in_the_tables_own_words() -> None:
    rows = ci.standard().document["quantum_vulnerable"]
    assert [(r["table"], r["family"]) for r in rows] == [
        ("Table 2", "ECDSA"),
        ("Table 2", "EdDSA"),
        ("Table 2", "RSA"),
        ("Table 4", "Finite Field DH and MQV"),
        ("Table 4", "Elliptic Curve DH and MQV"),
        ("Table 4", "RSA"),
    ]
    for row in rows:
        assert row["transition"] == ["Deprecated after 2030", "Disallowed after 2035"]
        assert (row["deprecated_after"], row["disallowed_after"]) == (2030, 2035)
    # EdDSA's row begins at 128 bits, the others at 112: as the table says.
    assert {r["key"]: r["min_strength_bits"] for r in rows} == {
        "ecdsa": 112,
        "eddsa": 128,
        "rsa_signature": 112,
        "finite_field_dh_mqv": 112,
        "elliptic_curve_dh_mqv": 112,
        "rsa_key_establishment": 112,
    }


def test_the_post_quantum_rows_are_tables_3_and_5() -> None:
    rows = ci.standard().document["post_quantum"]
    assert {r["key"]: r["table"] for r in rows} == {
        "ml_dsa": "Table 3",
        "slh_dsa": "Table 3",
        "lms_hss": "Table 3",
        "xmss": "Table 3",
        "ml_kem": "Table 5",
    }
    ml_kem = next(r for r in rows if r["key"] == "ml_kem")
    assert [p["name"] for p in ml_kem["parameter_sets"]] == [
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
    ]


def test_the_two_terms_are_quoted_with_their_section() -> None:
    terms = ci.standard().document["terms"]
    assert terms["section"] == "4.1"
    assert terms["deprecated"].startswith("Deprecated")
    assert terms["disallowed"].startswith("Disallowed")


# ── the table of names, held to the publication ──────────────────────────────


def test_the_table_of_names_says_which_edition_it_was_written_for() -> None:
    table = ci.names()
    assert table is not None and table.kind == "crosswalk"
    assert table.document["written_for"] == {"nist_ir_8547": "2026"}
    assert ci.available()


def test_every_family_has_a_row_of_the_publication_or_says_why_not() -> None:
    rows = {r["key"] for r in ci.standard().document["quantum_vulnerable"]} | {
        r["key"] for r in ci.standard().document["post_quantum"]
    }
    for key, family in ci.names().document["families"].items():
        if family["row"] is None:
            assert family["why"].strip() and family["why_id"].strip(), key
        else:
            assert family["row"] in rows, key
        assert family["name"] and family["name_id"], key


def test_the_groups_offered_are_groups_of_the_table_and_the_first_start_is_post_quantum() -> None:
    offers = ci.tls_offers()
    groups = {g["code"]: g for g in ci.names().document["tls"]["groups"]}
    # IANA TLS Supported Groups: the three hybrids of RFC 10024 first.
    assert offers["post_quantum"][:3] == (0x11EC, 0x11EB, 0x11ED)
    for code in offers["post_quantum"]:
        assert any(p["family"] == "ml_kem" for p in groups[code]["parts"]), code
    for code in offers["classical"]:
        assert all(p["family"] in ("ecdh", "ffdh") for p in groups[code]["parts"]), code
    assert not set(offers["post_quantum"]) & set(offers["classical"])
    assert ci.tls_group_name(0x11EC) == "X25519MLKEM768"
    assert ci.tls_group_name(29) == "x25519"
    assert ci.tls_group_name(0x7777) == "group 0x7777"


# ── what the tables say of one algorithm ─────────────────────────────────────


def _judge(usage: str, name: str, **more: Any) -> ci.Judgement:
    return ci.judge({"usage": usage, "name": name, **more})


@pytest.mark.parametrize(
    ("usage", "name", "more", "status", "tables"),
    [
        # TLS groups, by code point.
        (
            ci.TLS_KEY_EXCHANGE,
            "X25519MLKEM768",
            {"code": 0x11EC},
            ci.HYBRID,
            ["Table 5", "Table 4"],
        ),
        (
            ci.TLS_KEY_EXCHANGE,
            "SecP256r1MLKEM768",
            {"code": 0x11EB},
            ci.HYBRID,
            ["Table 4", "Table 5"],
        ),
        (ci.TLS_KEY_EXCHANGE, "MLKEM768", {"code": 513}, ci.POST_QUANTUM, ["Table 5"]),
        (ci.TLS_KEY_EXCHANGE, "x25519", {"code": 29}, ci.QUANTUM_VULNERABLE, ["Table 4"]),
        (ci.TLS_KEY_EXCHANGE, "secp256r1", {"code": 23}, ci.QUANTUM_VULNERABLE, ["Table 4"]),
        (ci.TLS_KEY_EXCHANGE, "ffdhe2048", {"code": 256}, ci.QUANTUM_VULNERABLE, ["Table 4"]),
        # A TLS 1.2 cipher suite says the kind, not the group.
        (
            ci.TLS_KEY_EXCHANGE,
            "ECDHE",
            {"cipher": "ECDHE-RSA-AES256-GCM-SHA384"},
            ci.QUANTUM_VULNERABLE,
            ["Table 4"],
        ),
        (
            ci.TLS_KEY_EXCHANGE,
            "DHE",
            {"cipher": "DHE-RSA-AES128-SHA"},
            ci.QUANTUM_VULNERABLE,
            ["Table 4"],
        ),
        (
            ci.TLS_KEY_EXCHANGE,
            "RSA key transport",
            {"cipher": "AES256-SHA"},
            ci.QUANTUM_VULNERABLE,
            ["Table 4"],
        ),
        (
            ci.TLS_KEY_EXCHANGE,
            "pre-shared key",
            {"cipher": "PSK-AES128-CBC-SHA"},
            ci.NOT_LISTED,
            [""],
        ),
        # Certificate keys, by identifier and size.
        (
            ci.CERTIFICATE_KEY,
            "RSA",
            {"oid": "1.2.840.113549.1.1.1", "bits": 2048},
            ci.QUANTUM_VULNERABLE,
            ["Table 2"],
        ),
        (
            ci.CERTIFICATE_KEY,
            "RSA",
            {"oid": "1.2.840.113549.1.1.1", "bits": 1024},
            ci.BELOW_TABLE,
            ["Table 2"],
        ),
        (
            ci.CERTIFICATE_KEY,
            "EC",
            {"oid": "1.2.840.10045.2.1", "bits": 256},
            ci.QUANTUM_VULNERABLE,
            ["Table 2"],
        ),
        (ci.CERTIFICATE_KEY, "Ed25519", {"oid": "1.3.101.112"}, ci.QUANTUM_VULNERABLE, ["Table 2"]),
        (ci.CERTIFICATE_KEY, "DSA", {"bits": 2048}, ci.NOT_LISTED, [""]),
        # A key whose name the reader could not give is found by its identifier.
        (ci.CERTIFICATE_KEY, "?", {"oid": "2.16.840.1.101.3.4.3.18"}, ci.POST_QUANTUM, ["Table 3"]),
        (ci.CERTIFICATE_KEY, "?", {"oid": "2.16.840.1.101.3.4.3.20"}, ci.POST_QUANTUM, ["Table 3"]),
        # Signature algorithms of a certificate.
        (
            ci.CERTIFICATE_SIGNATURE,
            "sha256WithRSAEncryption",
            {},
            ci.QUANTUM_VULNERABLE,
            ["Table 2"],
        ),
        (
            ci.CERTIFICATE_SIGNATURE,
            "x",
            {"oid": "1.2.840.10045.4.3.2"},
            ci.QUANTUM_VULNERABLE,
            ["Table 2"],
        ),
        (
            ci.CERTIFICATE_SIGNATURE,
            "x",
            {"oid": "2.16.840.1.101.3.4.3.17"},
            ci.POST_QUANTUM,
            ["Table 3"],
        ),
        # Tokens.
        (ci.TOKEN_SIGNATURE, "RS256", {}, ci.QUANTUM_VULNERABLE, ["Table 2"]),
        (ci.TOKEN_SIGNATURE, "ES256", {}, ci.QUANTUM_VULNERABLE, ["Table 2"]),
        (ci.TOKEN_SIGNATURE, "EdDSA", {}, ci.QUANTUM_VULNERABLE, ["Table 2"]),
        (ci.TOKEN_SIGNATURE, "ML-DSA-65", {}, ci.POST_QUANTUM, ["Table 3"]),
        (ci.TOKEN_SIGNATURE, "HS256", {}, ci.NOT_LISTED, [""]),
        (ci.TOKEN_SIGNATURE, "NONE", {}, ci.NOT_LISTED, [""]),
        # SSH.
        (ci.SSH_KEY_EXCHANGE, "mlkem768x25519-sha256", {}, ci.HYBRID, ["Table 5", "Table 4"]),
        (ci.SSH_KEY_EXCHANGE, "sntrup761x25519-sha512", {}, ci.COMBINED_UNLISTED, ["", "Table 4"]),
        (ci.SSH_KEY_EXCHANGE, "curve25519-sha256", {}, ci.QUANTUM_VULNERABLE, ["Table 4"]),
        (
            ci.SSH_KEY_EXCHANGE,
            "diffie-hellman-group14-sha256",
            {},
            ci.QUANTUM_VULNERABLE,
            ["Table 4"],
        ),
        (ci.SSH_KEY_EXCHANGE, "diffie-hellman-group1-sha1", {}, ci.BELOW_TABLE, ["Table 4"]),
        (ci.SSH_HOST_KEY, "ssh-ed25519", {}, ci.QUANTUM_VULNERABLE, ["Table 2"]),
        (ci.SSH_HOST_KEY, "rsa-sha2-512", {}, ci.QUANTUM_VULNERABLE, ["Table 2"]),
        (
            ci.SSH_HOST_KEY,
            "ssh-ed25519-cert-v01@openssh.com",
            {},
            ci.QUANTUM_VULNERABLE,
            ["Table 2"],
        ),
        (ci.SSH_HOST_KEY, "ssh-dss", {}, ci.NOT_LISTED, [""]),
        (ci.SSH_HOST_KEY, "ssh-mldsa-65", {}, ci.POST_QUANTUM, ["Table 3"]),
        # An app's signing certificate.
        (ci.APP_SIGNING_KEY, "RSA", {"bits": 4096}, ci.QUANTUM_VULNERABLE, ["Table 2"]),
        (
            ci.APP_CERTIFICATE_SIGNATURE,
            "sha256WithRSAEncryption",
            {},
            ci.QUANTUM_VULNERABLE,
            ["Table 2"],
        ),
    ],
)
def test_what_the_tables_say_of_a_name(usage, name, more, status, tables) -> None:
    judgement = _judge(usage, name, **more)
    assert judgement.status == status
    assert [part.row.table if part.row else "" for part in judgement.parts] == tables


def test_a_quantum_vulnerable_part_carries_the_rows_dates_and_a_post_quantum_one_none() -> None:
    hybrid = _judge(ci.TLS_KEY_EXCHANGE, "X25519MLKEM768", code=0x11EC)
    ml_kem, ecdh = hybrid.parts
    assert (ml_kem.status, ml_kem.parameter_set) == (ci.POST_QUANTUM, "ML-KEM-768")
    assert (ml_kem.row.deprecated_after, ml_kem.row.disallowed_after) == (None, None)
    assert (ecdh.status, ecdh.strength) == (ci.QUANTUM_VULNERABLE, 128)
    assert (ecdh.row.deprecated_after, ecdh.row.disallowed_after) == (2030, 2035)
    assert ecdh.row.family == "Elliptic Curve DH and MQV"


def test_a_name_the_table_does_not_hold_is_not_judged() -> None:
    for usage, name in (
        (ci.TOKEN_SIGNATURE, "XS512"),
        (ci.SSH_KEY_EXCHANGE, "frodokem976-sha384@example.org"),
        (ci.SSH_HOST_KEY, "x509v3-sign-something"),
        (ci.CERTIFICATE_KEY, "Dilithium-round-3"),
        (ci.TLS_KEY_EXCHANGE, "group 0x7777"),
        ("a usage that is not one", "RSA"),
    ):
        assert ci.judge({"usage": usage, "name": name}) == ci.Judgement(ci.NOT_RECOGNISED)
    # A cipher suite of a kind the table does not read off a name.
    assert ci.cipher_suite_key_exchange("SRP-RSA-AES-256-CBC-SHA") == ""
    assert ci.cipher_suite_key_exchange("TLS_AES_256_GCM_SHA384") == ""
    assert ci.cipher_suite_key_exchange("ECDHE-ECDSA-CHACHA20-POLY1305") == "ECDHE"
    assert ci.cipher_suite_key_exchange("AES128-GCM-SHA256") == "RSA key transport"


def test_the_markers_in_an_ssh_list_are_not_methods() -> None:
    assert not ci.is_ssh_algorithm("ext-info-s")
    assert not ci.is_ssh_algorithm("kex-strict-s-v00@openssh.com")
    assert ci.is_ssh_algorithm("curve25519-sha256")


def test_a_size_is_read_by_the_table_of_sizes() -> None:
    sizes = {
        512: (ci.BELOW_TABLE, 0),
        1024: (ci.BELOW_TABLE, 80),
        2048: (ci.QUANTUM_VULNERABLE, 112),
        3072: (ci.QUANTUM_VULNERABLE, 128),
        4096: (ci.QUANTUM_VULNERABLE, 128),
    }
    for bits, (status, strength) in sizes.items():
        judged = _judge(ci.CERTIFICATE_KEY, "RSA", bits=bits)
        assert (judged.status, judged.parts[0].strength) == (status, strength), bits
    # No size read: the row is still the family's, and nothing is said of strength.
    unsized = _judge(ci.CERTIFICATE_KEY, "RSA")
    assert (unsized.status, unsized.parts[0].strength) == (ci.QUANTUM_VULNERABLE, None)


# ── a new edition or a new name is a file ────────────────────────────────────


def test_a_new_edition_and_a_new_name_change_the_answers_without_a_change_of_code(
    tmp_path,
) -> None:
    """A made-up edition moves the dates and a made-up table names a group
    the shipped one does not: both are read, and neither needed code."""
    edition = _document("nist_ir_8547_2026.json")
    edition.update(version="2099", standard="NIST IR 8547 (a made-up edition)")
    for row in edition["quantum_vulnerable"]:
        row.update(deprecated_after=2028, disallowed_after=2032)
    _write(tmp_path, "nist_ir_8547_2099.json", edition)
    with registry.also_read(tmp_path):
        # The edition alone changes nothing: no table is written for it.
        assert ci.standard().version == "2026"
        ecdh = _judge(ci.TLS_KEY_EXCHANGE, "x25519", code=29).parts[0]
        assert ecdh.row.disallowed_after == 2035

    table = _document("riftscope_crypto_names.json")
    table.update(version="2", written_for={"nist_ir_8547": "2099"})
    table["tls"]["groups"].append(
        {"name": "MadeUpMLKEM", "code": 0x7777, "parts": [{"family": "ml_kem"}]}
    )
    table["tls"]["offers"]["post_quantum"].insert(0, 0x7777)
    _write(tmp_path, "riftscope_crypto_names_2.json", table)
    with registry.also_read(tmp_path):
        assert ci.standard().version == "2099"
        ecdh = _judge(ci.TLS_KEY_EXCHANGE, "x25519", code=29).parts[0]
        assert (ecdh.row.deprecated_after, ecdh.row.disallowed_after) == (2028, 2032)
        assert _judge(ci.TLS_KEY_EXCHANGE, "?", code=0x7777).status == ci.POST_QUANTUM
        assert ci.tls_offers()["post_quantum"][0] == 0x7777
        assert ci.tls_group_name(0x7777) == "MadeUpMLKEM"
        named = {e["standard"]: e["version"] for e in ci.manifest_entries()}
        assert named == {"nist_ir_8547": "2099", "riftscope_crypto_names": "2"}
    # Once the files are gone, what shipped is read again.
    assert ci.standard().version == "2026"
    assert _judge(ci.TLS_KEY_EXCHANGE, "?", code=0x7777).status == ci.NOT_RECOGNISED


def _broken(change) -> dict[str, Any]:
    table = copy.deepcopy(_document("riftscope_crypto_names.json"))
    table["version"] = "2"
    change(table)
    return table


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (lambda t: t["families"]["ecdh"].update(row="no_such_row"), "names the row 'no_such_row'"),
        (lambda t: t["families"]["dsa"].update(why=" "), "dsa has no row and does not say why"),
        (
            lambda t: t["jwt_algs"].append({"name": "XX1", "parts": [{"family": "nothing"}]}),
            "'XX1' names the family 'nothing'",
        ),
        (lambda t: t["ssh"]["host_keys"].append({"name": "x-y", "parts": []}), "'x-y' has no part"),
        (lambda t: t["families"]["rsa_signature"].update(sized="nope"), "sized by 'nope'"),
    ],
    ids=["row", "why", "family", "parts", "sized"],
)
def test_a_table_of_names_that_cannot_be_right_is_refused(tmp_path, change, says) -> None:
    _write(tmp_path, "riftscope_crypto_names_2.json", _broken(change))
    with registry.also_read(tmp_path), pytest.raises(ci.InventoryError) as refused:
        ci.available()
    assert says in str(refused.value)
    assert "riftscope_crypto_names_2.json" in str(refused.value)
    assert ci.available()


def test_a_table_written_for_an_edition_that_is_not_installed_judges_nothing(tmp_path) -> None:
    table = _document("riftscope_crypto_names.json")
    table.update(version="2", written_for={"nist_ir_8547": "1999"})
    _write(tmp_path, "riftscope_crypto_names_2.json", table)
    with registry.also_read(tmp_path):
        assert ci.standard() is None
        assert not ci.available()
        assert _judge(ci.TOKEN_SIGNATURE, "RS256").status == ci.NOT_RECOGNISED
        assert ci.tls_offers() == {"post_quantum": (), "classical": ()}


# ── the notebook a run keeps ─────────────────────────────────────────────────


def test_the_notebook_keeps_each_entry_once_by_the_check_that_read_it() -> None:
    book = ci.Notebook()
    assert book.of("tls_certificate") is None
    for _ in range(2):
        book.add(
            "tls_certificate",
            ci.CERTIFICATE_KEY,
            "RSA",
            at="lab.example:443",
            seen=ci.SERVER_CERTIFICATE,
            bits=2048,
            oid="1.2.840.113549.1.1.1",
            detail="CN=lab.example",
        )
    book.note("tls_certificate", ci.GROUP_NOT_READ_TLS12, at="lab.example:443")
    book.add("authn_session", ci.TOKEN_SIGNATURE, "RS256", at="account A", seen=ci.SESSION_TOKEN)
    kept = book.of("tls_certificate")
    assert kept == {
        "entries": [
            {
                "usage": "certificate_key",
                "name": "RSA",
                "at": "lab.example:443",
                "seen": "server_certificate",
                "detail": "CN=lab.example",
                "bits": 2048,
                "oid": "1.2.840.113549.1.1.1",
            }
        ],
        "not_read": [{"what": "group_not_read_tls12", "at": "lab.example:443"}],
    }
    assert json.loads(json.dumps(kept)) == kept
    assert [e["name"] for e in book.of("authn_session")["entries"]] == ["RS256"]


def test_the_notebook_refuses_a_word_a_report_has_no_sentence_for() -> None:
    book = ci.Notebook()
    with pytest.raises(ValueError, match="not a usage"):
        book.add("x", "made_up", "RSA", at="a", seen=ci.SERVER_CERTIFICATE)
    with pytest.raises(ValueError, match="not a usage"):
        book.add("x", ci.CERTIFICATE_KEY, "RSA", at="a", seen="made_up")
    with pytest.raises(ValueError, match="has words for"):
        book.note("x", "made_up", at="a")


def test_the_notebook_holds_a_name_to_a_length_and_a_count() -> None:
    book = ci.Notebook()
    book.add("x", ci.SSH_KEY_EXCHANGE, "k" * 5000, at="a\nb" * 500, seen=ci.SERVER_OFFERS)
    entry = book.of("x")["entries"][0]
    assert len(entry["name"]) == ci.MAX_NAME and len(entry["at"]) == ci.MAX_DETAIL
    assert "\n" not in entry["at"]
    for n in range(ci.MAX_ENTRIES + 50):
        book.add("y", ci.SSH_KEY_EXCHANGE, f"name-{n}", at="a", seen=ci.SERVER_OFFERS)
    assert len(book.of("y")["entries"]) == ci.MAX_ENTRIES


# ── an app's signing, from what its analysis keeps ───────────────────────────


def test_an_apps_signing_certificates_are_read_from_its_analysis() -> None:
    report = {
        "signing": {
            "schemes": ["v2"],
            "certificates": [
                {
                    "subject": "CN=Lab App",
                    "key_type": "RSA",
                    "key_bits": 2048,
                    "signature_hash": "sha256",
                    "signature_algorithm": "sha256WithRSAEncryption",
                    "signature_algorithm_oid": "1.2.840.113549.1.1.11",
                },
                # An analysis from before the algorithm was recorded: the key alone.
                {"subject": "CN=Old", "key_type": "EC", "key_bits": 256},
                {"subject": "CN=No key read"},
                "not a certificate",
            ],
        }
    }
    entries = ci.app_entries(report, "id.example.app")
    assert [(e["usage"], e["name"], e.get("bits")) for e in entries] == [
        ("app_signing_key", "RSA", 2048),
        ("app_certificate_signature", "sha256WithRSAEncryption", None),
        ("app_signing_key", "EC", 256),
    ]
    assert {e["at"] for e in entries} == {"id.example.app"}
    assert {e["seen"] for e in entries} == {ci.SIGNING_CERTIFICATE}
    assert [ci.judge(e).status for e in entries] == [ci.QUANTUM_VULNERABLE] * 3
    assert ci.app_entries(None, "x") == []
    assert ci.app_entries({"signing": "nothing"}, "x") == []
