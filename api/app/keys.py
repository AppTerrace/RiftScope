"""The keys this installation holds: one per purpose, each with an identifier.

Three secrets come from the environment.

``RS_SECRET_KEY`` signs sessions and the short-lived cookies of a sign-in. The
installation's own signing key is derived from it too
(app/installation_key.py). Only the API needs it.

``RS_DATA_KEY`` encrypts the secrets stored in the database (app/crypto.py).
The API and the scanner need it.

``RS_OAST_KEY`` signs the tokens of the out-of-band check (app/oast/tokens.py).
The API, the scanner and the callback listener need it; the listener needs
nothing else.

Where ``RS_DATA_KEY`` or ``RS_OAST_KEY`` is not set, the key is derived from
``RS_SECRET_KEY`` as it was before the three were separate, so an installation
that sets nothing keeps working, and the system check says that one secret
still does all three jobs.

Changing a key
--------------
A key that is replaced is listed in ``RS_SECRET_KEY_PREVIOUS`` or
``RS_DATA_KEY_PREVIOUS`` (several: separated by commas). A session signed with
a listed key is honoured until it expires. A stored secret encrypted under a
listed key is still read, and ``python -m app.keys rotate`` writes every one
of them again under the key in use; after that the listed key can go. Each
ciphertext and each session names its key by identifier, so what still
depends on an earlier key can be counted (``python -m app.keys status``).

An identifier is a short hash made from the key. It does not help anyone who
lacks the key to find it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import sys
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import MIN_SECRET_KEY_LENGTH, Settings, get_settings

SESSION, DATA, CALLBACK = "session", "data", "callback"

# The label the data key has always been derived under (app/crypto.py).
_DATA_INFO = b"riftscope.target-auth.v1"
# …and the callback tokens' (app/oast/tokens.py).
_CALLBACK_LABEL = b"riftscope-oast-v1"
_ID_LABEL = b"riftscope.key-id.v1"
ID_CHARS = 12

# What the settings fall back to where RS_SECRET_KEY is not set. Outside
# development it is no key: a process without RS_SECRET_KEY does not hold one.
_DEVELOPMENT_DEFAULT = "dev-insecure-change-me"


class NotHeld(RuntimeError):
    """This process was not given the key it was asked to use."""


@dataclass(frozen=True)
class Key:
    purpose: str
    material: bytes
    id: str
    # From a setting of its own (False: derived from the session secret).
    own: bool = True
    # The key new work is done with (False: an earlier one, read only).
    current: bool = True


def identifier(purpose: str, material: bytes) -> str:
    return hmac.new(material, _ID_LABEL + b"\0" + purpose.encode(), hashlib.sha256).hexdigest()[
        :ID_CHARS
    ]


def _listed(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _session_secrets(settings: Settings) -> list[str]:
    """The session secret in use, then the earlier ones. Empty where this
    process holds none."""
    current = settings.secret_key.strip()
    if not current or (current == _DEVELOPMENT_DEFAULT and not settings.is_development):
        return []
    return [current, *(s for s in _listed(settings.secret_key_previous) if s != current)]


def _data_material(secret: str) -> bytes:
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_DATA_INFO).derive(
        secret.encode("utf-8")
    )
    return base64.urlsafe_b64encode(derived)


def session_keys(settings: Settings | None = None) -> list[Key]:
    """The key sessions are signed with, then the earlier ones still honoured."""
    settings = settings or get_settings()
    return [
        Key(SESSION, s.encode("utf-8"), identifier(SESSION, s.encode("utf-8")), current=n == 0)
        for n, s in enumerate(_session_secrets(settings))
    ]


def session_secret(settings: Settings | None = None) -> str:
    secrets = _session_secrets(settings or get_settings())
    if not secrets:
        raise NotHeld("RS_SECRET_KEY is not set in this process")
    return secrets[0]


def data_keys(settings: Settings | None = None) -> list[Key]:
    """The key stored secrets are encrypted under, then every earlier key
    this process can still read with: the listed ones, and the keys once
    derived from the session secret."""
    settings = settings or get_settings()
    own = settings.data_key.strip()
    sources = [(own, True)] if own else []
    sources += [(s, True) for s in _listed(settings.data_key_previous)]
    sources += [(s, False) for s in _session_secrets(settings)]
    out: list[Key] = []
    seen: set[bytes] = set()
    for secret, is_own in sources:
        material = _data_material(secret)
        if material in seen:
            continue
        seen.add(material)
        out.append(Key(DATA, material, identifier(DATA, material), own=is_own, current=not out))
    return out


def data_key(settings: Settings | None = None) -> Key:
    held = data_keys(settings)
    if not held:
        raise NotHeld("RS_DATA_KEY is not set in this process")
    return held[0]


def callback_key(settings: Settings | None = None) -> Key:
    settings = settings or get_settings()
    own = settings.oast_key.strip()
    if own:
        secret = own
    else:
        held = _session_secrets(settings)
        if not held:
            raise NotHeld("RS_OAST_KEY is not set in this process")
        secret = held[0]
    material = hmac.new(secret.encode("utf-8"), _CALLBACK_LABEL, hashlib.sha256).digest()
    return Key(CALLBACK, material, identifier(CALLBACK, material), own=bool(own))


# ── Signed notes (sessions and the cookies of a sign-in) ────────────────────

# The kinds of note the session key signs. One key signs them all, so each
# says what it is, twice: a type in its header and an audience among its
# claims. A note is read only as the kind it was signed as: a note that says
# someone passed the first step of a sign-in is never a session.
SESSION_NOTE = "session"
SECOND_STEP_NOTE = "second-step"
SAML_REQUEST_NOTE = "saml-request"
NOTE_KINDS = frozenset({SESSION_NOTE, SECOND_STEP_NOTE, SAML_REQUEST_NOTE})
# The one algorithm notes are signed and read with.
NOTE_ALGORITHM = "HS256"
# What every note carries, whatever its kind.
_NOTE_CLAIMS = ("exp", "iat", "aud")


def note_type(kind: str) -> str:
    """The ``typ`` of a note's header."""
    return f"rs-{kind}+jwt"


def note_audience(kind: str) -> str:
    """The ``aud`` among a note's claims."""
    return f"riftscope:{kind}"


def _known(kind: str) -> None:
    if kind not in NOTE_KINDS:
        raise ValueError(f"no such kind of note: {kind!r}")


def sign_note(kind: str, claims: dict[str, Any]) -> str:
    """A signed token of one kind, that names the key it was signed with,
    its type and its audience. It must say when it was issued and when it
    ends."""
    _known(kind)
    held = session_keys()
    if not held:
        raise NotHeld("RS_SECRET_KEY is not set in this process")
    body = {**claims, "aud": note_audience(kind)}
    missing = [name for name in _NOTE_CLAIMS if name not in body]
    if missing:
        raise ValueError(f"a note must carry {', '.join(missing)}")
    return jwt.encode(
        body,
        held[0].material,
        algorithm=NOTE_ALGORITHM,
        headers={"kid": held[0].id, "typ": note_type(kind)},
    )


def read_note(kind: str, token: str, *, require: tuple[str, ...] = ()) -> dict[str, Any]:
    """The claims of a note of this kind that one of the held session keys
    signed. Raises ``jwt.PyJWTError`` for anything else: another algorithm
    or none, a key this installation lacks, a note of another kind (its
    type or its audience), one past its end, and one without ``exp``,
    ``iat``, ``aud`` or a claim named in ``require``.

    A token that names its key is checked against that key alone. One that
    names none is tried against each."""
    _known(kind)
    header = jwt.get_unverified_header(token)
    # Read before the signature is checked, and so only to refuse: once the
    # signature holds, the header it covers is the one that was signed.
    if header.get("typ") != note_type(kind):
        raise jwt.InvalidTokenError("not a note of this kind")
    named = header.get("kid")
    held = session_keys()
    if named is not None:
        # The sender's text, compared as bytes: characters no key identifier
        # has are a mismatch like any other, not an error (compare_digest
        # takes no text that is not ASCII).
        wanted = str(named).encode("utf-8", "backslashreplace")
        held = [k for k in held if hmac.compare_digest(k.id.encode(), wanted)]
    refused: jwt.PyJWTError = jwt.InvalidKeyError("signed with a key this installation lacks")
    for key in held:
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key.material,
                algorithms=[NOTE_ALGORITHM],
                audience=note_audience(kind),
                options={"require": [*_NOTE_CLAIMS, *require]},
            )
        except jwt.InvalidSignatureError as e:
            refused = e
            continue
        return claims
    raise refused


# ── What is wrong with the keys a process was given ─────────────────────────


def _weak(name: str, value: str, settings: Settings) -> str | None:
    value = value.strip()
    if value.lower().startswith("change-me"):
        return f"{name} is still the placeholder from the example file"
    if settings.is_development:
        return None
    if value.startswith("dev-"):
        return f"{name} must be set outside development"
    if len(value) < MIN_SECRET_KEY_LENGTH:
        return f"{name} must be at least {MIN_SECRET_KEY_LENGTH} characters"
    return None


def problem(settings: Settings | None = None) -> str | None:
    """Why the purpose keys given to this process cannot be used (None: they
    can). The session key has its own check (``Settings.secret_key_problem``),
    which only the API applies."""
    settings = settings or get_settings()
    named = {
        "RS_DATA_KEY": settings.data_key.strip(),
        "RS_OAST_KEY": settings.oast_key.strip(),
    }
    for name, value in named.items():
        if value and (found := _weak(name, value, settings)):
            return found
    if settings.is_development:
        return None
    session = settings.secret_key.strip()
    given = [v for v in (session, *named.values()) if v and v != _DEVELOPMENT_DEFAULT]
    if len(set(given)) != len(given):
        return (
            "RS_SECRET_KEY, RS_DATA_KEY and RS_OAST_KEY must differ: a key shared between "
            "two purposes gives whoever holds one the other"
        )
    return None


def scanner_problem(settings: Settings | None = None) -> str | None:
    """Why the scanner cannot start on the keys it was given."""
    settings = settings or get_settings()
    if found := problem(settings):
        return found
    if not data_keys(settings):
        return (
            "RS_DATA_KEY is not set: the scanner reads the stored target credentials with it. "
            "Give it the value the API has"
        )
    from app.oast import tokens

    if tokens.public_url():
        try:
            callback_key(settings)
        except NotHeld:
            return (
                "RS_OAST_KEY is not set, and RS_OAST_PUBLIC_URL is: the scanner signs the "
                "callback tokens with that key. Give it the value the API has"
            )
    return None


def scanner_holds_session_key(settings: Settings | None = None) -> bool:
    """Whether this process could sign a session. The scanner runs a browser
    on pages a target wrote; it should not be able to."""
    settings = settings or get_settings()
    return bool(_session_secrets(settings)) and not settings.is_development


def listener_problem(settings: Settings | None = None, environ: Any = None) -> str | None:
    """Why the callback listener must not start on what it was given. It is
    the one service targets reach, and it needs one key: the callback tokens'.
    Outside development it refuses to hold any other."""
    import os

    settings = settings or get_settings()
    environ = os.environ if environ is None else environ
    if found := problem(settings):
        return found
    if settings.is_development:
        return None
    surplus = [
        name
        for name in (
            "RS_SECRET_KEY",
            "RS_SECRET_KEY_PREVIOUS",
            "RS_DATA_KEY",
            "RS_DATA_KEY_PREVIOUS",
        )
        if str(environ.get(name, "")).strip()
    ]
    if surplus:
        return (
            f"The callback listener was given {', '.join(surplus)}. It is reached by targets "
            "and needs only RS_OAST_KEY: remove the rest from its environment"
        )
    if not settings.oast_key.strip():
        return (
            "RS_OAST_KEY is not set: the callback listener recognises this installation's "
            "tokens with it. Give it the value the API has (openssl rand -hex 32 to make one)"
        )
    return None


# ── The command ─────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> int:
    from app import key_rotation

    return key_rotation.main(sys.argv[1:] if argv is None else argv)


if __name__ == "__main__":
    raise SystemExit(main())
