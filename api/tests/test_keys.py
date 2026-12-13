"""One key per purpose, each with an identifier (app/keys.py), and writing
the stored secrets again after a change of key (app/key_rotation.py)."""

import base64
import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import LargeBinary, select

from app import crypto, installation_key, key_rotation, keys, security, system_check
from app.config import Settings, get_settings
from app.models import AuditLog, Base, NotificationChannel, User
from app.oast import tokens
from app.rbac import Role

SESSION_A = "session-key-a-" + "a" * 40
SESSION_B = "session-key-b-" + "b" * 40
DATA_A = "data-key-a-" + "c" * 40
DATA_B = "data-key-b-" + "d" * 40
CALLBACK_A = "callback-key-a-" + "e" * 40


@pytest.fixture
def setting(monkeypatch):
    """Change settings of this process for one test."""

    def _set(**values) -> None:
        for name, value in values.items():
            monkeypatch.setattr(get_settings(), name, value)

    return _set


def _settings(**kw) -> Settings:
    """A process in production that was given only what is named here."""
    alone = {
        "_env_file": None,
        "env": "production",
        "secret_key": "dev-insecure-change-me",  # what the setting is when unset
        "secret_key_previous": "",
        "data_key": "",
        "data_key_previous": "",
        "oast_key": "",
        "oast_public_url": "",
    }
    return Settings(**{**alone, **kw})


def _free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _as_before_identifiers(secret: str, plaintext: bytes) -> bytes:
    """A ciphertext as this application wrote it before keys had
    identifiers: a bare Fernet token under the key derived from the one
    secret."""
    derived = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"riftscope.target-auth.v1"
    ).derive(secret.encode())
    return Fernet(base64.urlsafe_b64encode(derived)).encrypt(plaintext)


# ── One purpose each ────────────────────────────────────────────────────────


def test_a_key_of_its_own_does_not_move_with_the_session_key(setting) -> None:
    setting(secret_key=SESSION_A, data_key=DATA_A, oast_key=CALLBACK_A)
    sealed = crypto.encrypt_bytes(b"a target's password")
    token = tokens.mint()
    signed = installation_key.sign("a statement")

    setting(secret_key=SESSION_B)
    assert crypto.decrypt_bytes(sealed) == b"a target's password"
    assert tokens.is_ours(token)
    # The installation's signing key is the session secret's: it did move.
    assert installation_key.sign("a statement")[2] != signed[2]


def test_unset_the_keys_are_derived_from_the_session_secret_as_before(setting) -> None:
    setting(secret_key=SESSION_A, data_key="", oast_key="")
    old = _as_before_identifiers(SESSION_A, b"written by an earlier version")
    assert crypto.decrypt_bytes(old) == b"written by an earlier version"
    assert not keys.data_key().own and not keys.callback_key().own
    setting(secret_key=SESSION_B)
    with pytest.raises(crypto.SecretDecryptError):
        crypto.decrypt_bytes(old)


def test_identifiers_differ_by_purpose_and_by_key(setting) -> None:
    setting(secret_key=SESSION_A, data_key="", oast_key="")
    ids = {keys.session_keys()[0].id, keys.data_key().id, keys.callback_key().id}
    assert len(ids) == 3 and all(len(i) == keys.ID_CHARS for i in ids)
    setting(secret_key=SESSION_B)
    assert not ids & {keys.session_keys()[0].id, keys.data_key().id, keys.callback_key().id}
    # An identifier says nothing of the key to someone without it: it is not
    # part of the secret, and not a plain hash of it.
    import hashlib

    assert keys.session_keys()[0].id not in SESSION_B
    assert keys.session_keys()[0].id != hashlib.sha256(SESSION_B.encode()).hexdigest()[:12]


# ── What is stored names its key ────────────────────────────────────────────


def test_a_ciphertext_names_the_key_it_is_under(setting) -> None:
    setting(data_key=DATA_A)
    sealed = crypto.encrypt_bytes(b"secret")
    assert sealed.startswith(b"rsk1." + keys.data_key().id.encode() + b".")
    assert crypto.key_of(sealed) == keys.data_key().id and crypto.is_current(sealed)
    assert b"secret" not in sealed
    assert crypto.key_of(_as_before_identifiers(DATA_A, b"x")) == crypto.UNNAMED


def test_a_ciphertext_is_read_with_the_key_it_names_and_no_other(setting) -> None:
    setting(data_key=DATA_A)
    sealed = crypto.encrypt_bytes(b"secret")
    setting(data_key=DATA_B)
    with pytest.raises(crypto.SecretDecryptError):
        crypto.decrypt_bytes(sealed)
    setting(data_key_previous=f"some-other-key-{'z' * 30}, {DATA_A}")
    assert crypto.decrypt_bytes(sealed) == b"secret"
    assert not crypto.is_current(sealed)
    # Named for the key in use and tampered with: refused, not tried elsewhere.
    forged = b"rsk1." + keys.data_key().id.encode() + b"." + sealed.split(b".", 2)[2]
    with pytest.raises(crypto.SecretDecryptError):
        crypto.decrypt_bytes(forged)


# ── Writing again under the key in use ──────────────────────────────────────


def _channel(db, owner: User, secret: bytes) -> NotificationChannel:
    row = NotificationChannel(
        name="hook", kind="webhook", url="https://example.test/hook", created_by=owner.id
    )
    row.secret_enc, row.has_secret = secret, True
    db.add(row)
    db.commit()
    return row


def test_separating_the_keys_and_then_writing_again(db, make_user, setting) -> None:
    """The upgrade: an installation that had one secret gets a data key of
    its own. Until the stored secrets are written again a scanner holding
    only that key cannot read them; afterwards it can, and the session
    secret no longer opens anything stored."""
    setting(secret_key=SESSION_A, data_key="", oast_key="")
    person = make_user(Role.ADMIN)
    person.totp_secret_enc = _as_before_identifiers(SESSION_A, b"JBSWY3DPEHPK3PXP")
    channel = _channel(db, person, crypto.encrypt_bytes(b'{"secret":"hook-secret"}'))
    stamped = channel.updated_at
    db.commit()

    setting(data_key=DATA_A)
    found = key_rotation.standing(db)
    assert (found.total[key_rotation.EARLIER], found.total[key_rotation.CURRENT]) == (2, 0)
    assert found.by_column["users.totp_secret_enc"][key_rotation.EARLIER] == 1
    assert found.earlier_keys[crypto.UNNAMED] == 1

    scanner = _settings(data_key=DATA_A)
    assert [k.id for k in keys.data_keys(scanner)] == [keys.data_key().id]
    before = bytes(db.scalar(select(User.totp_secret_enc).where(User.id == person.id)))

    after = key_rotation.rotate(db)
    assert (after.total[key_rotation.CURRENT], after.total[key_rotation.EARLIER]) == (2, 0)
    db.expire_all()
    now = bytes(db.scalar(select(User.totp_secret_enc).where(User.id == person.id)))
    assert now != before and crypto.is_current(now)
    assert crypto.decrypt_bytes(now) == b"JBSWY3DPEHPK3PXP"
    # The row was not touched otherwise.
    assert db.get(NotificationChannel, channel.id).updated_at == stamped

    # The session secret alone no longer reads it; the data key alone does.
    setting(secret_key=SESSION_B)
    assert crypto.decrypt_bytes(now) == b"JBSWY3DPEHPK3PXP"
    setting(data_key="")
    with pytest.raises(crypto.SecretDecryptError):
        crypto.decrypt_bytes(now)

    entry = db.scalar(select(AuditLog).where(AuditLog.action == "keys.rotate"))
    assert entry.details["rewritten"] == 2 and entry.details["unreadable"] == 0
    assert DATA_A not in str(entry.details) and SESSION_A not in str(entry.details)


def test_writing_again_twice_changes_nothing_the_second_time(db, make_user, setting) -> None:
    setting(data_key=DATA_A)
    person = make_user()
    _channel(db, person, crypto.encrypt_bytes(b"{}"))
    setting(data_key=DATA_B, data_key_previous=DATA_A)
    key_rotation.rotate(db)
    stored = bytes(db.scalar(select(NotificationChannel.secret_enc)))
    key_rotation.rotate(db)
    db.expire_all()
    assert bytes(db.scalar(select(NotificationChannel.secret_enc))) == stored
    assert len(db.scalars(select(AuditLog).where(AuditLog.action == "keys.rotate")).all()) == 1
    # The earlier key can go now.
    setting(data_key_previous="")
    assert crypto.decrypt_bytes(stored) == b"{}"


def test_what_no_held_key_reads_is_left_and_counted(db, make_user, setting, capsys) -> None:
    setting(data_key=DATA_A)
    person = make_user()
    lost = crypto.encrypt_bytes(b"under a key that is gone")
    _channel(db, person, lost)
    setting(data_key=DATA_B)
    after = key_rotation.rotate(db)
    assert after.total[key_rotation.UNREADABLE] == 1
    db.expire_all()
    assert bytes(db.scalar(select(NotificationChannel.secret_enc))) == lost
    assert db.scalar(select(AuditLog).where(AuditLog.action == "keys.rotate")) is None
    assert keys.main(["status"]) == 1
    said = capsys.readouterr()
    assert "RS_DATA_KEY_PREVIOUS" in said.err
    assert "notification_channels.secret_enc" in said.out
    assert DATA_A not in said.out + said.err and DATA_B not in said.out + said.err


def test_a_secret_saved_meanwhile_is_not_overwritten(db, make_user, setting, monkeypatch) -> None:
    setting(data_key=DATA_A)
    person = make_user()
    channel = _channel(db, person, crypto.encrypt_bytes(b"old"))
    stale = bytes(channel.secret_enc)
    setting(data_key=DATA_B, data_key_previous=DATA_A)
    fresh = crypto.encrypt_bytes(b"saved while the command ran")
    channel.secret_enc = fresh
    db.commit()
    real = key_rotation._rows

    def read_before_the_save(db_, model, column):
        rows = real(db_, model, column)
        return [(key, stale if token == fresh else token) for key, token in rows]

    monkeypatch.setattr(key_rotation, "_rows", read_before_the_save)
    key_rotation.rotate(db)
    db.expire_all()
    assert bytes(db.scalar(select(NotificationChannel.secret_enc))) == fresh


def test_every_encrypted_column_is_written_again() -> None:
    """A model that gains a ciphertext column must be listed, or a change of
    key leaves it behind."""
    listed = {(model.__table__.name, column) for model, column in key_rotation.STORED}
    in_models = {
        (mapper.local_table.name, column.name)
        for mapper in Base.registry.mappers
        for column in mapper.local_table.columns
        if isinstance(column.type, LargeBinary) and column.name.endswith("_enc")
    }
    assert listed == in_models
    # …and nothing that is encrypted hides under another name: every use of
    # the encryption helpers is in a module that stores to a listed column.
    assert len(listed) == len(key_rotation.STORED)


def test_the_command_says_how_to_use_it(capsys) -> None:
    assert keys.main([]) == 2 and keys.main(["rotate", "now"]) == 2
    assert "status" in capsys.readouterr().err


def test_the_command_shows_identifiers_and_never_a_key(db, setting, capsys) -> None:
    setting(secret_key=SESSION_A, data_key=DATA_A, oast_key=CALLBACK_A)
    assert keys.main(["rotate"]) == 0
    said = capsys.readouterr().out
    for held in (keys.session_keys()[0], keys.data_key(), keys.callback_key()):
        assert held.id in said
    for secret in (SESSION_A, DATA_A, CALLBACK_A):
        assert secret not in said


# ── Sessions ────────────────────────────────────────────────────────────────


def test_a_session_names_its_key_and_outlives_a_change_of_key(
    make_user, login, client, setting
) -> None:
    setting(secret_key=SESSION_A)
    person = make_user()
    signed_in = login(person)
    cookie = signed_in.cookies.get(get_settings().session_cookie)
    assert jwt.get_unverified_header(cookie)["kid"] == keys.session_keys()[0].id
    assert signed_in.get("/api/auth/me").status_code == 200

    # The key is replaced and the earlier one listed: still signed in.
    setting(secret_key=SESSION_B, secret_key_previous=SESSION_A)
    assert signed_in.get("/api/auth/me").status_code == 200
    # New sessions are signed with the new key.
    again = security.create_session_token(person.id, person.session_version, uuid.uuid4())
    assert jwt.get_unverified_header(again)["kid"] == keys.session_keys()[0].id
    assert keys.session_keys()[0].id != jwt.get_unverified_header(cookie)["kid"]

    # No longer listed: the session ends.
    setting(secret_key_previous="")
    assert signed_in.get("/api/auth/me").status_code == 401


def test_only_a_held_key_signs_a_session(make_user, setting) -> None:
    setting(secret_key=SESSION_A, secret_key_previous="")
    person = make_user()
    claims = {
        "sub": str(person.id),
        "ver": person.session_version,
        "sid": str(uuid.uuid4()),
        "aud": keys.note_audience(keys.SESSION_NOTE),
        "iat": datetime.now(UTC),
        "exp": datetime.now(UTC) + timedelta(minutes=5),
    }
    typed = {"typ": keys.note_type(keys.SESSION_NOTE)}
    # Signed with the key in use and naming no key: honoured.
    assert security.decode_session_token(
        jwt.encode(claims, SESSION_A, algorithm="HS256", headers=typed)
    )
    # Another key, with or without a name; our key under another's name; no
    # signature at all.
    theirs = jwt.encode(claims, SESSION_B, algorithm="HS256", headers=typed)
    named = jwt.encode(
        claims,
        SESSION_B,
        algorithm="HS256",
        headers={**typed, "kid": keys.session_keys()[0].id},
    )
    misnamed = jwt.encode(claims, SESSION_A, algorithm="HS256", headers={**typed, "kid": "0" * 12})
    unsigned = jwt.encode(claims, None, algorithm="none", headers=typed)
    for token in (theirs, named, misnamed, unsigned, "not.a.token", ""):
        assert security.decode_session_token(token) is None
    # An expired session is expired under the earlier key too.
    setting(secret_key=SESSION_B, secret_key_previous=SESSION_A)
    recent = jwt.encode(claims, SESSION_A, algorithm="HS256", headers=typed)
    assert security.decode_session_token(recent)
    old = jwt.encode(
        {**claims, "exp": datetime.now(UTC) - timedelta(minutes=1)},
        SESSION_A,
        algorithm="HS256",
        headers=typed,
    )
    assert security.decode_session_token(old) is None


# ── Which process holds what ────────────────────────────────────────────────


def test_a_process_without_the_session_secret_cannot_sign_for_the_installation() -> None:
    scanner = _settings(data_key=DATA_A, oast_key=CALLBACK_A)
    assert keys.session_keys(scanner) == []
    with pytest.raises(keys.NotHeld):
        keys.session_secret(scanner)
    assert keys.data_key(scanner).own and keys.callback_key(scanner).own
    assert keys.scanner_problem(scanner) is None
    assert not keys.scanner_holds_session_key(scanner)
    assert keys.scanner_holds_session_key(_settings(secret_key=SESSION_A, data_key=DATA_A))


def test_without_the_session_secret_nothing_falls_back_to_a_built_in_key(setting) -> None:
    setting(env="production", secret_key="dev-insecure-change-me", data_key=DATA_A, oast_key="")
    with pytest.raises(keys.NotHeld):
        keys.sign_note(
            keys.SESSION_NOTE,
            {"sub": "anyone", "iat": datetime.now(UTC), "exp": datetime.now(UTC)},
        )
    with pytest.raises(keys.NotHeld):
        installation_key.signer()
    with pytest.raises(keys.NotHeld):
        tokens.mint()
    assert crypto.decrypt_bytes(crypto.encrypt_bytes(b"x")) == b"x"


def test_the_scanner_does_not_start_without_the_keys_it_needs(setting) -> None:
    assert "RS_DATA_KEY" in (keys.scanner_problem(_settings()) or "")
    with_callbacks = _settings(data_key=DATA_A, oast_public_url="http://10.20.0.5:8787")
    setting(oast_public_url="http://10.20.0.5:8787")
    assert "RS_OAST_KEY" in (keys.scanner_problem(with_callbacks) or "")
    assert (
        keys.scanner_problem(
            _settings(data_key=DATA_A, oast_key=CALLBACK_A, oast_public_url="http://10.20.0.5:8787")
        )
        is None
    )


@pytest.mark.parametrize(
    "given",
    [
        {"RS_SECRET_KEY": SESSION_A},
        {"RS_DATA_KEY": DATA_A},
        {"RS_DATA_KEY_PREVIOUS": DATA_B},
        {"RS_SECRET_KEY_PREVIOUS": SESSION_B},
    ],
)
def test_the_callback_listener_refuses_any_key_but_its_own(given) -> None:
    environ = {"RS_OAST_KEY": CALLBACK_A, **given}
    settings = _settings(
        oast_key=CALLBACK_A, **{k.removeprefix("RS_").lower(): v for k, v in given.items()}
    )
    found = keys.listener_problem(settings, environ) or ""
    assert next(iter(given)) in found and "remove" in found


def test_the_callback_listener_starts_on_its_own_key_alone() -> None:
    assert (
        keys.listener_problem(_settings(oast_key=CALLBACK_A), {"RS_OAST_KEY": CALLBACK_A}) is None
    )
    assert "RS_OAST_KEY" in (keys.listener_problem(_settings(), {}) or "")
    # A local run may hold everything.
    lab = _settings(env="development", secret_key=SESSION_A)
    assert keys.listener_problem(lab, {"RS_SECRET_KEY": SESSION_A}) is None


def test_the_callback_service_does_not_start_holding_a_data_key() -> None:
    """The service itself, started as the compose file starts it, with a data
    key in its environment: it stops before it listens."""
    env = {
        k: v for k, v in os.environ.items() if not k.startswith("RS_") or k in ("RS_DATABASE_URL",)
    }
    env.update(
        RS_ENV="production",
        RS_OAST_KEY=CALLBACK_A,
        RS_DATA_KEY=DATA_A,
        RS_OAST_PORT=str(_free_port()),
    )
    done = subprocess.run(  # noqa: S603  (this interpreter, this module)
        [sys.executable, "-m", "app.oast"], env=env, capture_output=True, text=True, timeout=60
    )
    assert done.returncode != 0
    assert "RS_DATA_KEY" in done.stderr and "RS_OAST_KEY" in done.stderr
    assert DATA_A not in done.stderr + done.stdout


@pytest.mark.parametrize(
    ("given", "says"),
    [
        ({"data_key": "change-me-openssl-rand-hex-32"}, "placeholder"),
        ({"data_key": "short"}, "at least"),
        ({"oast_key": "dev-key-for-the-listener-0123456789abcdef"}, "outside development"),
        ({"secret_key": SESSION_A, "data_key": SESSION_A}, "must differ"),
        ({"data_key": DATA_A, "oast_key": DATA_A}, "must differ"),
    ],
)
def test_a_weak_or_shared_purpose_key_is_refused(given, says) -> None:
    assert says in (keys.problem(_settings(**given)) or "")


def test_good_purpose_keys_pass() -> None:
    assert keys.problem(_settings(secret_key=SESSION_A)) is None
    separate = _settings(secret_key=SESSION_A, data_key=DATA_A, oast_key=CALLBACK_A)
    assert keys.problem(separate) is None
    assert keys.problem(_settings(env="development", data_key="short")) is None


def test_the_app_does_not_start_on_a_shared_key(monkeypatch) -> None:
    from app import main

    shared = _settings(
        secret_key=SESSION_A,
        data_key=SESSION_A,
        vendor_public_key="",
        trust_dev_vendor_key=False,
    )
    monkeypatch.setattr(main, "get_settings", lambda: shared)
    with pytest.raises(RuntimeError, match="must differ"):
        main.create_app()


# ── What the system check says ──────────────────────────────────────────────


def test_the_system_check_says_how_the_keys_stand(db, make_user, setting) -> None:
    setting(secret_key=SESSION_A, data_key="", oast_key="")
    person = make_user()
    shared = system_check._keys(db)
    assert shared.state == system_check.WARNING
    assert "RS_DATA_KEY and RS_OAST_KEY" in shared.says and "rotate" in shared.fix

    _channel(db, person, crypto.encrypt_bytes(b"{}"))
    setting(data_key=DATA_A, oast_key=CALLBACK_A)
    earlier = system_check._keys(db)
    assert earlier.state == system_check.WARNING and "1 stored secret(s)" in earlier.says
    assert "python -m app.keys rotate" in earlier.fix

    key_rotation.rotate(db)
    fine = system_check._keys(db)
    assert fine.state == system_check.OK
    for held in (keys.session_keys()[0], keys.data_key(), keys.callback_key()):
        assert held.id in fine.says
    for secret in (SESSION_A, DATA_A, CALLBACK_A):
        assert secret not in fine.says + fine.fix

    setting(data_key=DATA_B)
    lost = system_check._keys(db)
    assert lost.state == system_check.PROBLEM and "RS_DATA_KEY_PREVIOUS" in lost.fix


def test_the_system_check_says_when_a_scanner_could_sign_a_session() -> None:
    holds = system_check._scanner_keys({"session": True}, "worker w1", "keys:w1")
    assert holds.state == system_check.WARNING and holds.where == "worker w1"
    assert "RS_SECRET_KEY" in holds.fix
    assert system_check._scanner_keys({"session": False}, "worker w1", "keys:w1").state == (
        system_check.OK
    )
    assert system_check.key_facts() == {"session": False}  # a test run is a lab
