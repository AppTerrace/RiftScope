"""Every token the session key signs says what it is, and is read only as
that (ASVS 5.0.0 V9.1.2, V9.2.1 to V9.2.4; roadmap package P1-10).

Three kinds of note are signed with one key: a session, the note between
the two steps of a sign-in, and the note that ties a SAML request to a
browser. Each names its kind in its header (``typ``) and among its claims
(``aud``), says when it was issued and when it ends, and is signed with
HS256 and nothing else. The API tokens (``rs_…``) are not signed tokens:
they are random and looked up (tests/test_api_tokens.py)."""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import keys, saml, second_factor, security
from app.config import get_settings
from app.main import create_app
from app.models import UserSession
from tests.conftest import PASSWORD

COOKIE = "rs_session"
KINDS = sorted(keys.NOTE_KINDS)


def _browser() -> TestClient:
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    return c


def _answer(token: str) -> int:
    """What a request that presents ``token`` as its session is answered."""
    c = _browser()
    c.cookies.set(COOKIE, token)
    return c.get("/api/auth/me").status_code


def _times(minutes: float = 5) -> dict[str, datetime]:
    now = datetime.now(UTC)
    return {"iat": now, "exp": now + timedelta(minutes=minutes)}


def _with_cookie(name: str, value: str) -> Request:
    return Request({"type": "http", "headers": [(b"cookie", f"{name}={value}".encode())]})


@pytest.fixture
def session(db, make_user, client):
    """A signed-in account: its token, and the claims a session carries."""
    user = make_user()
    r = client.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    token = str(client.cookies.get(COOKIE))
    return user, token, keys.read_note(keys.SESSION_NOTE, token)


def _key() -> tuple[bytes, str]:
    held = keys.session_keys()[0]
    return held.material, held.id


def _signed(claims: dict, *, algorithm: str = "HS256", **headers) -> str:
    """A token under the session key, with the header and claims as given
    and nothing added: what someone who held the key could make."""
    material, key_id = _key()
    return jwt.encode(claims, material, algorithm=algorithm, headers={"kid": key_id, **headers})


# ── What a note says of itself ───────────────────────────────────────────────


def test_a_session_token_names_its_kind_twice_its_key_and_its_times(session) -> None:
    _user, token, claims = session
    header = jwt.get_unverified_header(token)
    assert header["alg"] == "HS256" == keys.NOTE_ALGORITHM
    assert header["typ"] == "rs-session+jwt" and header["kid"] == keys.session_keys()[0].id
    assert claims["aud"] == "riftscope:session"
    assert {"sub", "ver", "sid", "iat", "exp", "aud"} <= set(claims)
    lifetime = get_settings().session_ttl_minutes * 60
    assert claims["exp"] - claims["iat"] == lifetime


def test_the_version_before_takes_no_note_of_this_one(session) -> None:
    """The version before this one read a session token with no audience
    asked for (``jwt.decode`` with the key and HS256, nothing else), and
    such a reader refuses a token that names one. Every note of this version
    names its audience, so after a downgrade of migration 0095 no session
    issued since is taken there, ended or not: everyone signs in again, as
    the migration says."""
    _user, token, _claims = session
    material, _key_id = _key()
    for note in (token, *(keys.sign_note(kind, {"sub": "x", **_times()}) for kind in KINDS)):
        with pytest.raises(jwt.InvalidAudienceError):
            jwt.decode(note, material, algorithms=["HS256"])


def test_each_kind_has_a_type_and_an_audience_of_its_own() -> None:
    assert KINDS == ["saml-request", "second-step", "session"]
    assert len({keys.note_type(k) for k in KINDS}) == len(KINDS)
    assert len({keys.note_audience(k) for k in KINDS}) == len(KINDS)
    for kind in KINDS:
        token = keys.sign_note(kind, {"sub": "x", **_times()})
        assert jwt.get_unverified_header(token)["typ"] == keys.note_type(kind)
        assert keys.read_note(kind, token)["aud"] == keys.note_audience(kind)


def test_a_note_cannot_be_signed_without_a_kind_or_its_times() -> None:
    with pytest.raises(ValueError, match="no such kind"):
        keys.sign_note("access", {"sub": "x", **_times()})
    with pytest.raises(ValueError, match="no such kind"):
        keys.read_note("access", "a.b.c")
    for missing in ("iat", "exp"):
        claims = {"sub": "x", **_times()}
        del claims[missing]
        with pytest.raises(ValueError, match=missing):
            keys.sign_note(keys.SESSION_NOTE, claims)
    # The audience is the kind's: what the caller wrote is not what is signed.
    token = keys.sign_note(keys.SESSION_NOTE, {"aud": "riftscope:second-step", **_times()})
    assert keys.read_note(keys.SESSION_NOTE, token)["aud"] == "riftscope:session"


# ── A note of one kind is not read as another ────────────────────────────────


@pytest.mark.parametrize("signed_as", KINDS)
@pytest.mark.parametrize("read_as", KINDS)
def test_a_note_is_read_only_as_the_kind_it_was_signed_as(signed_as: str, read_as: str) -> None:
    token = keys.sign_note(signed_as, {"sub": "x", **_times()})
    if signed_as == read_as:
        assert keys.read_note(read_as, token)["sub"] == "x"
    else:
        with pytest.raises(jwt.PyJWTError):
            keys.read_note(read_as, token)


def test_the_type_and_the_audience_are_each_asked_for(session) -> None:
    _user, token, claims = session
    assert _answer(token) == 200
    session_type = keys.note_type(keys.SESSION_NOTE)
    # The same claims under the same key, as someone who held it could sign.
    assert _answer(_signed(claims, typ=session_type)) == 200
    refused = {
        "no type": _signed(claims),
        "the type every JWT has": _signed(claims, typ="JWT"),
        "another kind's type": _signed(claims, typ=keys.note_type(keys.SECOND_STEP_NOTE)),
        "no audience": _signed({k: v for k, v in claims.items() if k != "aud"}, typ=session_type),
        "another kind's audience": _signed(
            {**claims, "aud": keys.note_audience(keys.SECOND_STEP_NOTE)}, typ=session_type
        ),
        "an audience that only begins like ours": _signed(
            {**claims, "aud": "riftscope:session:other"}, typ=session_type
        ),
    }
    for why, forged in refused.items():
        assert security.decode_session_token(forged) is None, why
        assert _answer(forged) == 401, why


def test_the_note_between_the_steps_of_a_sign_in_is_never_a_session(db, session) -> None:
    user, _token, claims = session
    # Everything a session carries, the record's id included, in a note of
    # the kind a person holds after the password alone.
    note = keys.sign_note(keys.SECOND_STEP_NOTE, {**claims, "method": "password"})
    assert second_factor.read_pending(_with_cookie(second_factor.PENDING_COOKIE, note)) is not None
    assert security.decode_session_token(note) is None
    assert _answer(note) == 401
    request_note = keys.sign_note(keys.SAML_REQUEST_NOTE, {**claims, "rid": "_abc"})
    assert saml.read_state(_with_cookie(saml.STATE_COOKIE, request_note)) == "_abc"
    assert _answer(request_note) == 401
    # The session record is untouched by the attempts.
    record = db.get(UserSession, uuid.UUID(claims["sid"]))
    assert record is not None and record.ended_at is None and record.user_id == user.id


def test_a_session_is_never_a_note_of_a_sign_in(session) -> None:
    _user, token, claims = session
    assert second_factor.read_pending(_with_cookie(second_factor.PENDING_COOKIE, token)) is None
    assert saml.read_state(_with_cookie(saml.STATE_COOKIE, token)) is None
    # Nor with the claims those notes ask for added to it.
    dressed = keys.sign_note(keys.SESSION_NOTE, {**claims, "method": "password", "rid": "_abc"})
    assert second_factor.read_pending(_with_cookie(second_factor.PENDING_COOKIE, dressed)) is None
    assert saml.read_state(_with_cookie(saml.STATE_COOKIE, dressed)) is None


# ── The algorithm ────────────────────────────────────────────────────────────


def _unsigned(header: dict, claims: dict) -> str:
    def part(value: dict) -> str:
        raw = json.dumps(value, separators=(",", ":"), default=str).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    return f"{part(header)}.{part(claims)}."


def test_no_algorithm_but_the_one_is_read(session) -> None:
    _user, _token, claims = session
    typ = keys.note_type(keys.SESSION_NOTE)
    _material, key_id = _key()
    # The right key, another algorithm of the same family.
    for algorithm in ("HS384", "HS512"):
        other = _signed(claims, algorithm=algorithm, typ=typ)
        assert security.decode_session_token(other) is None, algorithm
        assert _answer(other) == 401, algorithm
    # No signature, said in every spelling a careless reader takes.
    for none in ("none", "None", "NONE", "nOnE"):
        bare = _unsigned({"alg": none, "typ": typ, "kid": key_id}, claims)
        assert security.decode_session_token(bare) is None, none
        assert _answer(bare) == 401, none
    # A signature cut off a good token.
    good = _signed(claims, typ=typ)
    assert _answer(good) == 200
    assert _answer(good.rsplit(".", 1)[0] + ".") == 401


def test_a_key_the_token_brings_is_not_a_key(session) -> None:
    """A header may name where to fetch a key, or carry one. None of it is
    read: the keys are the installation's own, chosen by identifier."""
    _user, _token, claims = session
    typ = keys.note_type(keys.SESSION_NOTE)
    theirs = "k" * 48
    for brought in (
        {"jwk": {"kty": "oct", "k": base64.urlsafe_b64encode(theirs.encode()).decode()}},
        {"jku": "https://keys.example.test/jwks.json"},
        {"x5u": "https://keys.example.test/cert.pem"},
    ):
        forged = jwt.encode(claims, theirs, algorithm="HS256", headers={"typ": typ, **brought})
        assert security.decode_session_token(forged) is None, brought
        assert _answer(forged) == 401, brought


# ── The times ────────────────────────────────────────────────────────────────


def test_a_token_is_read_only_inside_its_time(session) -> None:
    _user, _token, claims = session
    typ = keys.note_type(keys.SESSION_NOTE)
    now = datetime.now(UTC)
    refused = {
        "past its end": {**claims, "exp": now - timedelta(seconds=5)},
        "no end": {k: v for k, v in claims.items() if k != "exp"},
        "no time of issue": {k: v for k, v in claims.items() if k != "iat"},
        "issued in the future": {**claims, "iat": now + timedelta(hours=1)},
        "not yet valid": {**claims, "nbf": now + timedelta(hours=1)},
    }
    for why, changed in refused.items():
        forged = _signed(changed, typ=typ)
        assert security.decode_session_token(forged) is None, why
        assert _answer(forged) == 401, why
    for kind in KINDS:
        over = keys.sign_note(
            kind, {"sub": "x", "iat": now - timedelta(minutes=9), "exp": now - timedelta(seconds=5)}
        )
        with pytest.raises(jwt.ExpiredSignatureError):
            keys.read_note(kind, over)


def test_a_session_token_must_name_its_account_version_and_record(session) -> None:
    _user, _token, claims = session
    for missing in ("sub", "ver", "sid"):
        short = keys.sign_note(keys.SESSION_NOTE, {k: v for k, v in claims.items() if k != missing})
        assert security.decode_session_token(short) is None, missing
        assert _answer(short) == 401, missing
    assert (
        security.session_issued_at(keys.sign_note(keys.SECOND_STEP_NOTE, {"sub": "x", **_times()}))
        is None
    )


def test_a_key_identifier_none_of_ours_has_is_refused_whatever_its_characters() -> None:
    """``kid`` is the sender's text. One that no held key has is a key this
    installation lacks, whatever it is made of: characters outside ASCII
    included, which the comparison of identifiers once raised on. Every
    reader then refuses the note, the SAML request's too, which takes only
    the library's refusals."""
    state_cookie = get_settings().cookie_name(saml.STATE_COOKIE)
    for kid in ("é", "\ud800", "k" * 12):
        for kind in KINDS:
            claims = {"sub": "x", "rid": "r", "aud": keys.note_audience(kind), **_times()}
            forged = _signed(claims, typ=keys.note_type(kind), kid=kid)
            with pytest.raises(jwt.InvalidKeyError):
                keys.read_note(kind, forged)
            if kind == keys.SAML_REQUEST_NOTE:
                assert saml.read_state(_with_cookie(state_cookie, forged)) is None
            if kind == keys.SESSION_NOTE:
                assert security.decode_session_token(forged) is None
                assert _answer(forged) == 401
