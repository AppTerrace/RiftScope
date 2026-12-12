"""The registry of signature schemes (app/offline/schemes.py, docs/adr/0030).

It imports nothing of the product, and neither does this file: keys are made
with the registry's own ``generate`` when the test runs.
"""

import ast
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed448, rsa

from app.offline import schemes

DOC = b"what was signed"


def _pem(private_key) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def test_two_schemes_are_built_in_and_ed25519_is_what_no_name_means() -> None:
    assert schemes.known() == ("ed25519", "ml-dsa-65")
    assert schemes.DEFAULT == schemes.ED25519 == "ed25519"
    assert schemes.get("ed25519").signature_bytes == 64
    # FIPS 204, Table 2: an ML-DSA-65 signature is 3309 bytes.
    assert schemes.get("ml-dsa-65").signature_bytes == 3309
    assert schemes.is_known("ml-dsa-65") and not schemes.is_known("ml-dsa-66")
    assert not schemes.is_known(None) and not schemes.is_known(65)
    with pytest.raises(schemes.UnknownScheme, match="it knows: ed25519, ml-dsa-65"):
        schemes.get("ml-dsa-66")


@pytest.mark.parametrize("name", ["ed25519", "ml-dsa-65"])
def test_a_scheme_signs_verifies_and_survives_pem(name: str) -> None:
    scheme = schemes.get(name)
    key = scheme.generate()
    pem = _pem(key)
    assert schemes.scheme_of(pem) == name
    assert schemes.read_public_key(pem) == (name, pem)
    # The same key pasted with other line breaks has the same normal form.
    assert schemes.read_public_key(pem.replace(b"\n", b"\r\n"))[1] == pem
    signature = key.sign(DOC)
    assert len(signature) == scheme.signature_bytes
    assert schemes.verify(pem, DOC, signature)
    assert schemes.verify(pem, DOC, signature, name)
    assert not schemes.verify(pem, DOC + b"!", signature)
    changed = bytearray(signature)
    changed[len(changed) // 2] ^= 0x04
    assert not schemes.verify(pem, DOC, bytes(changed))
    # PKCS#8 and back: the tools keep a key in a file this way.
    stored = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    again = serialization.load_pem_private_key(stored, password=None)
    assert schemes.of_private_key(again) is scheme
    assert schemes.verify(pem, DOC, again.sign(DOC))


def test_a_name_must_agree_with_the_key() -> None:
    ed = schemes.get("ed25519").generate()
    ml = schemes.get("ml-dsa-65").generate()
    assert not schemes.verify(_pem(ed), DOC, ed.sign(DOC), "ml-dsa-65")
    assert not schemes.verify(_pem(ml), DOC, ml.sign(DOC), "ed25519")
    assert not schemes.verify(_pem(ed), DOC, ml.sign(DOC))
    assert not schemes.verify(_pem(ml), DOC, ed.sign(DOC))
    assert not schemes.verify(_pem(ed), DOC, ed.sign(DOC), "no-such-scheme")


def test_a_key_of_no_registered_scheme_is_not_read() -> None:
    for other in (
        ed448.Ed448PrivateKey.generate(),
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
    ):
        with pytest.raises(ValueError, match="not a public key of a scheme"):
            schemes.read_public_key(_pem(other))
        assert not schemes.verify(_pem(other), DOC, b"\x00" * 64)
    for junk in (b"", b"-----BEGIN PUBLIC KEY-----\nMCow\n-----END PUBLIC KEY-----\n"):
        with pytest.raises(ValueError):
            schemes.read_public_key(junk)


def test_an_identifier_and_a_kind_of_key_are_each_registered_once() -> None:
    ed = schemes.get("ed25519")
    with pytest.raises(ValueError, match="already registered"):
        schemes.register(ed)
    with pytest.raises(ValueError, match="a scheme for Ed25519PublicKey is already registered"):
        schemes.register(
            schemes.Scheme(
                "ed25519-again",
                "Ed25519",
                ed.public_key_type,
                ed.private_key_type,
                64,
                ed.generate,
                ed.verify,
            )
        )
    with pytest.raises(ValueError, match="not a scheme identifier"):
        schemes.register(schemes.Scheme("Not An Id", "x", int, int, 1, ed.generate, ed.verify))
    assert schemes.known() == ("ed25519", "ml-dsa-65")


def test_the_setting_is_parsed_in_its_order_and_strictly() -> None:
    assert schemes.parse_required("ed25519") == ("ed25519",)
    assert schemes.parse_required("ml-dsa-65, ED25519; ml-dsa-65") == ("ml-dsa-65", "ed25519")
    with pytest.raises(ValueError, match="names no signature scheme"):
        schemes.parse_required("")
    with pytest.raises(ValueError, match="'dilithium3', which is not a signature scheme"):
        schemes.parse_required("ed25519,dilithium3")


def test_the_registry_imports_nothing_of_the_product() -> None:
    """The vendor's tools and the Update Server's copy use it as it stands."""
    tree = ast.parse(Path(schemes.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert "app" not in imported
    assert imported <= {
        "__future__",
        "re",
        "collections",
        "dataclasses",
        "functools",
        "typing",
        "cryptography",
    }
