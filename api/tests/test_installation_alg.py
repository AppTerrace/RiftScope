"""What the installation's own key signs names its algorithm, and verification
reads the name through the registry of schemes (app/installation_key.py,
docs/adr/0030-crypto-agility.md).

An audit checkpoint, a released report's manifest and the record of a risk
acceptance each carry ``"alg": "ed25519/v1"`` inside what is signed. Nothing
here adds a second scheme for the installation's key; what is shown is that
the reader dispatches on the name and refuses one it does not know.
"""

import base64
import json

from sqlalchemy import text

from app import audit, audit_checkpoints, installation_key
from app.offline import schemes, signing


def _signed(statement: dict, key: signing.Signer | None = None) -> tuple[str, str, str]:
    key = key or installation_key.signer()
    said = json.dumps(statement, sort_keys=True, separators=(",", ":"))
    signature = base64.b64encode(key.sign(said.encode())).decode("ascii")
    return said, signature, key.public_key_pem().decode()


def test_the_name_statements_carry_is_the_scheme_of_the_key_that_signs_them() -> None:
    assert installation_key.ALG == "ed25519/v1"
    assert installation_key.scheme_of(installation_key.ALG) == installation_key.signer().scheme
    assert installation_key.known_algs() == ("ed25519/v1", "ml-dsa-65/v1")
    assert audit_checkpoints.ALG == installation_key.ALG
    for unknown in ("ed25519", "ed25519/v2", "rsa-pss/v1", "", None, 1, ["ed25519/v1"]):
        assert installation_key.scheme_of(unknown) is None, unknown


def test_a_statement_holds_by_the_scheme_it_names() -> None:
    statement, signature, pem = _signed({"what": "test", "alg": installation_key.ALG})
    assert installation_key.problem(statement, signature, pem) == ""
    assert installation_key.holds(statement, signature, pem)
    changed = statement.replace("test", "tset")
    assert installation_key.problem(changed, signature, pem) == installation_key.NOT_OF_STATEMENT
    assert not installation_key.holds(statement, "not base64", pem)


def test_a_statement_that_names_an_unknown_algorithm_is_refused_with_the_reason() -> None:
    # Signed for real with the installation's key: only the name is unknown.
    statement, signature, pem = _signed({"what": "test", "alg": "xmss-sha2-10/v1"})
    said = installation_key.problem(statement, signature, pem)
    assert "names a signature algorithm this RiftScope does not know (xmss-sha2-10/v1" in said
    assert "it knows ed25519/v1, ml-dsa-65/v1" in said and "Upgrade RiftScope first" in said
    assert not installation_key.holds(statement, signature, pem)
    # A later form of a known scheme is as unknown as a new scheme.
    statement, signature, pem = _signed({"what": "test", "alg": "ed25519/v2"})
    assert "does not know (ed25519/v2" in installation_key.problem(statement, signature, pem)


def test_a_statement_that_names_no_algorithm_is_refused() -> None:
    for statement in ({"what": "test"}, {"what": "test", "alg": None}):
        said, signature, pem = _signed(statement)
        assert "names no signature algorithm" in installation_key.problem(said, signature, pem)
    signature, pem, _ = installation_key.sign("not json at all")
    assert "names no signature algorithm" in installation_key.problem(
        "not json at all", signature, pem
    )


def test_a_statement_is_never_checked_under_a_key_of_another_scheme() -> None:
    # It says ML-DSA-65 and was signed with the Ed25519 key.
    statement, signature, pem = _signed({"what": "test", "alg": "ml-dsa-65/v1"})
    assert installation_key.problem(statement, signature, pem) == installation_key.NOT_OF_STATEMENT
    # It says Ed25519 and was signed with an ML-DSA-65 key.
    other = signing.LocalSigner.generate(schemes.ML_DSA_65)
    statement, signature, pem = _signed({"what": "test", "alg": "ed25519/v1"}, other)
    assert installation_key.problem(statement, signature, pem) == installation_key.NOT_OF_STATEMENT


def test_the_reader_goes_through_the_registry_for_a_scheme_it_does_not_sign_with() -> None:
    """No second installation key is built. A statement that names ML-DSA-65
    and is signed with such a key is read all the same: the reader's part of
    a later change of key is already there."""
    other = signing.LocalSigner.generate(schemes.ML_DSA_65)
    statement, signature, pem = _signed({"what": "test", "alg": "ml-dsa-65/v1"}, other)
    assert installation_key.holds(statement, signature, pem)
    assert not installation_key.holds(statement + " ", signature, pem)


def _as_the_table_owner(db, sql: str, params: dict) -> None:
    db.execute(text("ALTER TABLE audit_checkpoints DISABLE TRIGGER USER"))
    db.execute(text(sql), params)
    db.execute(text("ALTER TABLE audit_checkpoints ENABLE TRIGGER USER"))
    db.commit()
    db.expire_all()


def test_a_checkpoint_whose_statement_names_an_unknown_algorithm_is_reported(db) -> None:
    audit.record(db, action="test.event", entity_type="thing", entity_id="1")
    db.commit()
    row = audit_checkpoints.make(db)
    db.commit()
    assert row is not None and json.loads(row.statement)["alg"] == "ed25519/v1"
    assert audit_checkpoints.signature_problem(row) == ""
    assert audit_checkpoints.standing(db).ok

    # The same statement naming another algorithm, signed again with this
    # installation's key: the signature is good, and the name is not one
    # this build can check by.
    said = json.loads(row.statement)
    said["alg"] = "slh-dsa-sha2-128s/v1"
    statement, signature, _ = _signed(said)
    _as_the_table_owner(
        db,
        "UPDATE audit_checkpoints SET statement = :s, signature = :g WHERE seq = :n",
        {"s": statement, "g": signature, "n": row.seq},
    )
    found = audit_checkpoints.standing(db)
    assert not found.ok
    assert found.problems[0].startswith(
        f"Checkpoint {row.seq}: its statement names a signature algorithm this RiftScope "
        "does not know (slh-dsa-sha2-128s/v1"
    )
    fresh = db.query(type(row)).filter_by(seq=row.seq).one()
    assert fresh.statement == statement and not audit_checkpoints.signature_holds(fresh)

    # With the name removed altogether it is refused too.
    del said["alg"]
    statement, signature, _ = _signed(said)
    _as_the_table_owner(
        db,
        "UPDATE audit_checkpoints SET statement = :s, signature = :g WHERE seq = :n",
        {"s": statement, "g": signature, "n": row.seq},
    )
    assert "names no signature algorithm" in audit_checkpoints.standing(db).problems[0]
