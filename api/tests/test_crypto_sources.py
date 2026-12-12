"""What the session check and the app analysis give the cryptographic
inventory (app/crypto_inventory.py): the ``alg`` of a session's tokens, and
the algorithms of an app's signing certificate. Nothing here connects
anywhere; the TLS and SSH sources have their own tests (test_tls_groups.py,
test_ssh_algorithms.py)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID

from app import crypto_inventory as ci
from app.apk import signing
from app.enums import TargetAuthKind, TestClass
from app.scanning import checks, session_checks
from app.scanning.access_matrix import Account
from app.scanning.auth import AuthSession, build_auth_spec

from .tls_util import make_cert

# ── a token's algorithm (PQ3) ────────────────────────────────────────────────


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


STRONG = "f3b1c6f0a94e4c2e9d7a51b2c8e6d4a0"


def _token(claims: dict, alg: str, secret: str | None = None) -> str:
    secret = secret or STRONG
    head = _b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    if alg.lower() == "none":
        return f"{head}.{body}."
    if alg.startswith("HS"):
        digest = {"HS256": hashlib.sha256, "HS512": hashlib.sha512}[alg]
        signature = hmac.new(secret.encode(), f"{head}.{body}".encode(), digest).digest()
    else:
        # A signature this test cannot make and the check does not verify.
        signature = hashlib.sha512(f"{head}.{body}.{alg}".encode()).digest()
    return f"{head}.{body}.{_b64(signature)}"


def _bearer(token: str, label: str = "api") -> Account:
    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER,
        config={"header_name": "Authorization"},
        secret={"header_value": f"Bearer {token}"},
    )
    return Account(label, 100, AuthSession(spec, "http://127.0.0.1:1/"), own=True)


SOON = int(time.time()) + 600


@pytest.mark.parametrize(
    ("alg", "status"),
    [
        ("RS256", ci.QUANTUM_VULNERABLE),
        ("ES384", ci.QUANTUM_VULNERABLE),
        ("EdDSA", ci.QUANTUM_VULNERABLE),
        ("ML-DSA-65", ci.POST_QUANTUM),
        ("HS256", ci.NOT_LISTED),
        ("none", ci.NOT_LISTED),
        ("XS999", ci.NOT_RECOGNISED),
    ],
)
def test_the_alg_of_a_sessions_token_is_listed_and_nothing_else_of_it(alg, status) -> None:
    token = _token({"sub": "7", "role": "clerk", "email": "a@lab.test", "exp": SOON}, alg)
    book = ci.Notebook()
    list(session_checks._token_findings(_bearer(token), "/api/login", book))
    kept = book.of("session_management")
    assert kept == {
        "entries": [
            {
                "usage": "token_signature",
                "name": alg,
                "at": "/api/login",
                "seen": "session_token",
                "detail": "api",
            }
        ],
        "not_read": [],
    }
    assert ci.judge(kept["entries"][0]).status == status
    # Neither the token nor a part of it, nor a claim or its value, is kept.
    written = json.dumps(kept)
    for part in (*token.split("."), "clerk", "a@lab.test", "role", "email"):
        assert not part or part not in written


def test_listing_the_alg_changes_no_finding_and_what_is_not_a_token_is_not_listed() -> None:
    for alg in ("HS256", "none", "RS256"):
        token = _token({"sub": "7"}, alg, secret="secret")
        without = list(session_checks._token_findings(_bearer(token), "/api/login"))
        book = ci.Notebook()
        with_it = list(session_checks._token_findings(_bearer(token), "/api/login", book))
        assert [(f.title, f.severity, f.evidence) for f in with_it] == [
            (f.title, f.severity, f.evidence) for f in without
        ]
        assert book.of("session_management") is not None
    book = ci.Notebook()
    opaque = _bearer("0123456789abcdef0123456789abcdef")
    assert list(session_checks._token_findings(opaque, "/api/login", book)) == []
    assert book.of("session_management") is None


def test_the_session_check_is_given_the_runs_inventory(monkeypatch) -> None:
    given: dict = {}

    def check(client, base_url, accounts, **kw):
        given.update(kw)
        return iter(())

    monkeypatch.setattr(session_checks, "check", check)
    ctx = checks.CheckContext()
    list(checks.check_session_management(object(), "https://lab.test/", ctx))
    assert given["crypto"] is ctx.crypto
    assert TestClass.SESSION_MANAGEMENT.value == session_checks.INVENTORY_STAGE


# ── an app's signing certificate (PQ5) ───────────────────────────────────────


def test_a_signing_certificate_keeps_its_algorithm_identifiers() -> None:
    rsa_cert, _key = make_cert(("CN-of-an-app",), use_rsa=True)
    described = signing._describe(rsa_cert)
    assert (described.key_type, described.key_bits, described.signature_hash) == (
        "RSA",
        2048,
        "sha256",
    )
    assert described.key_oid == "1.2.840.113549.1.1.1"
    assert described.signature_algorithm == "sha256WithRSAEncryption"
    assert described.signature_algorithm_oid == "1.2.840.113549.1.1.11"
    kept = described.as_dict()
    assert {"key_oid", "signature_algorithm", "signature_algorithm_oid"} <= set(kept)

    entries = ci.app_entries({"signing": {"certificates": [kept]}}, "id.example.app")
    assert [(e["usage"], e["name"], e.get("bits"), e.get("oid")) for e in entries] == [
        ("app_signing_key", "RSA", 2048, "1.2.840.113549.1.1.1"),
        ("app_certificate_signature", "sha256WithRSAEncryption", None, "1.2.840.113549.1.1.11"),
    ]
    judged = [ci.judge(e) for e in entries]
    assert [j.status for j in judged] == [ci.QUANTUM_VULNERABLE, ci.QUANTUM_VULNERABLE]
    assert [j.parts[0].row.table for j in judged] == ["Table 2", "Table 2"]

    ec_cert, _key = make_cert(("CN-of-an-app",))
    ec_kept = signing._describe(ec_cert).as_dict()
    (ec_key, ec_signed) = ci.app_entries({"signing": {"certificates": [ec_kept]}}, "x")
    assert (ec_key["name"], ec_key["bits"], ec_signed["name"]) == ("EC", 256, "ecdsa-with-SHA256")


def test_a_signing_key_of_a_kind_the_analysis_has_no_length_for_is_found_by_identifier() -> None:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        key = mldsa.MLDSA65PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lab App")])
        now = datetime.now(UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=30))
            .sign(key, None)
        )
    except Exception:  # noqa: BLE001 — a build without ML-DSA
        pytest.skip("the local libraries cannot make an ML-DSA certificate")
    kept = signing._describe(cert).as_dict()
    assert kept["key_bits"] == 0 and kept["key_oid"] == "2.16.840.1.101.3.4.3.18"
    key_entry, signed = ci.app_entries({"signing": {"certificates": [kept]}}, "id.example.app")
    assert "bits" not in key_entry
    assert [ci.judge(e).status for e in (key_entry, signed)] == [ci.POST_QUANTUM] * 2
    assert ci.judge(key_entry).parts[0].parameter_set == "ML-DSA-65"
