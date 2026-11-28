"""A request signed per call: a rule chosen from a short fixed menu, not code.

Some APIs take no request that does not carry a signature computed over the
request itself — a keyed hash (HMAC) over a text built from the method, the
path, the time and so on. A token pasted once cannot do that. A target (or one
of its further accounts) may therefore be given a **signing rule**, and the
scan's client then signs every request it sends to the target's own origin.

The menu — everything a rule can say:

  ``algorithm``         ``hmac-sha256`` or ``hmac-sha512``.
  ``parts``             What the signed text is built from, in this order,
                        each at most once, at least one:
                          ``method``      the method, upper case (``GET``);
                          ``path``        the path as it is sent (``/api/items``);
                          ``query``       the query as it is sent, without the
                                          ``?`` ("" where there is none);
                          ``body_hash``   the SHA-256 of the body, lower-case
                                          hex (of nothing, for a request
                                          without one);
                          ``timestamp``   the time of signing, as
                                          ``timestamp_format`` writes it;
                          ``nonce``       32 hex digits, new for each request.
  ``separator``         What stands between two parts: ``newline``, ``none``,
                        ``pipe`` (``|``), ``colon``, ``ampersand`` or ``space``.
  ``header``            The header the signature is put in.
  ``encoding``          The signature as ``hex`` (lower case) or ``base64``.
  ``prefix``            Text put before the signature in that header (for
                        example ``HMAC-SHA256 Signature=``); may be empty.
  ``timestamp_header``  The header the timestamp is sent in — required when
                        ``timestamp`` is a part, since the target must read
                        the same time to check the signature.
  ``timestamp_format``  ``unix`` (seconds), ``unix_ms`` or ``iso8601``
                        (``2026-11-28T10:15:00Z``).
  ``nonce_header``      The header the nonce is sent in — required when
                        ``nonce`` is a part.
  ``body_hash_header``  Optionally, a header the body's hash is also sent in.
  ``secret_encoding``   How the stored secret becomes the key: as it is
                        written (``text``), or decoded from ``hex`` or
                        ``base64``.

The signed text is the parts' values joined by the separator; the signature is
the HMAC of that text under the secret. Nothing else can be said: no rule
names a header to copy the secret into, and a rule whose fixed text (the
prefix, a header's name) holds the secret, or that signs nothing, is refused
(:func:`rule_from`). The secret is stored encrypted with the login's other
secrets and is masked wherever the scan writes something down; the signature
is not the secret, and is sent.

The rule is applied last, after the address, the headers and the body of a
request are settled and after the request was vetted (the scope, the window,
the address), and it only adds headers: what was checked is what is sent.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

ALGORITHMS = {"hmac-sha256": hashlib.sha256, "hmac-sha512": hashlib.sha512}
PARTS = ("method", "path", "query", "body_hash", "timestamp", "nonce")
SEPARATORS = {
    "newline": "\n",
    "none": "",
    "pipe": "|",
    "colon": ":",
    "ampersand": "&",
    "space": " ",
}
ENCODINGS = ("hex", "base64")
TIMESTAMP_FORMATS = ("unix", "unix_ms", "iso8601")
SECRET_ENCODINGS = ("text", "hex", "base64")
MAX_PREFIX = 200
# A key shorter than this is no key: a few characters are guessed from one
# signed request.
MIN_SECRET_BYTES = 8


@dataclass(frozen=True)
class SigningRule:
    """One signing rule, checked, with its key."""

    algorithm: str
    parts: tuple[str, ...]
    separator: str  # the menu's name for it
    header: str
    encoding: str = "hex"
    prefix: str = ""
    timestamp_header: str = ""
    timestamp_format: str = "unix"
    nonce_header: str = ""
    body_hash_header: str = ""
    secret_encoding: str = "text"  # noqa: S105 — how the key is read, not a key
    key: bytes = b""

    def config(self) -> dict[str, Any]:
        """The rule as it is stored and shown: everything but the key."""
        return {
            "algorithm": self.algorithm,
            "parts": list(self.parts),
            "separator": self.separator,
            "header": self.header,
            "encoding": self.encoding,
            "prefix": self.prefix,
            "timestamp_header": self.timestamp_header,
            "timestamp_format": self.timestamp_format,
            "nonce_header": self.nonce_header,
            "body_hash_header": self.body_hash_header,
            "secret_encoding": self.secret_encoding,
        }


def _key(secret: str, encoding: str) -> bytes:
    if encoding == "text":
        return secret.encode("utf-8")
    try:
        if encoding == "hex":
            return bytes.fromhex(secret.strip())
        return base64.b64decode(secret.strip(), validate=True)
    except (ValueError, binascii.Error) as e:
        raise ValueError(f"the signing secret is not {encoding}") from e


def rule_from(config: Any, secret: str) -> SigningRule:
    """The rule a stored (or typed) ``config`` and its ``secret`` describe.
    Raises ``ValueError``, in words for whoever set it up, for anything
    outside the menu and for a rule that would send the secret itself."""
    # (Imported here: the auth module imports this one.)
    from app.scanning.auth import _header_safe, validate_header_name

    if not isinstance(config, dict):
        raise ValueError("a signing rule is a set of named choices")
    settings = set(SigningRule.__dataclass_fields__) - {"key"}
    unknown = sorted(set(config) - settings)
    if unknown:
        raise ValueError(f"a signing rule has no setting named '{unknown[0]}'")
    algorithm = str(config.get("algorithm") or "hmac-sha256").lower()
    if algorithm not in ALGORITHMS:
        raise ValueError("a request is signed with hmac-sha256 or hmac-sha512")
    raw_parts = config.get("parts")
    parts = tuple(str(p) for p in raw_parts) if isinstance(raw_parts, list | tuple) else ()
    if not parts:
        raise ValueError(
            "a signing rule names at least one part of the request to sign: a signature "
            "over nothing is the same for every request"
        )
    for part in parts:
        if part not in PARTS:
            raise ValueError(f"'{part[:40]}' is not a part a request is signed over")
    if len(set(parts)) != len(parts):
        raise ValueError("each part is signed once")
    separator = str(config.get("separator") or "newline")
    if separator not in SEPARATORS:
        raise ValueError("the parts are joined by newline, none, pipe, colon, ampersand or space")
    encoding = str(config.get("encoding") or "hex")
    if encoding not in ENCODINGS:
        raise ValueError("the signature is written as hex or base64")
    timestamp_format = str(config.get("timestamp_format") or "unix")
    if timestamp_format not in TIMESTAMP_FORMATS:
        raise ValueError("the timestamp is written as unix, unix_ms or iso8601")
    secret_encoding = str(config.get("secret_encoding") or "text")
    if secret_encoding not in SECRET_ENCODINGS:
        raise ValueError("the signing secret is read as text, hex or base64")
    header = str(config.get("header") or "").strip()
    if not header:
        raise ValueError("a signing rule names the header the signature is sent in")
    names = {
        "timestamp_header": str(config.get("timestamp_header") or "").strip(),
        "nonce_header": str(config.get("nonce_header") or "").strip(),
        "body_hash_header": str(config.get("body_hash_header") or "").strip(),
    }
    for name in (header, *(n for n in names.values() if n)):
        validate_header_name(name)
    if "timestamp" in parts and not names["timestamp_header"]:
        raise ValueError(
            "the timestamp is signed, so the target must be sent it: name the header it goes in"
        )
    if "nonce" in parts and not names["nonce_header"]:
        raise ValueError(
            "the nonce is signed, so the target must be sent it: name the header it goes in"
        )
    used = [header.lower(), *(n.lower() for n in names.values() if n)]
    if len(set(used)) != len(used):
        raise ValueError(
            "the signature, the timestamp, the nonce and the body hash each have a header "
            "of their own"
        )
    prefix = str(config.get("prefix") or "")
    if len(prefix) > MAX_PREFIX or not _header_safe(prefix):
        raise ValueError(
            f"the text before the signature is printable ASCII, {MAX_PREFIX} characters at most"
        )
    if not secret:
        raise ValueError("a signing secret is required")
    key = _key(secret, secret_encoding)
    if len(key) < MIN_SECRET_BYTES:
        raise ValueError(f"a signing secret has at least {MIN_SECRET_BYTES} bytes")
    # The one way a rule from this menu could send the key: as fixed text.
    fixed = [prefix, header, *names.values()]
    forms = {secret, secret.strip()}
    forms |= {key.hex(), base64.b64encode(key).decode("ascii")}
    with_text = key.decode("utf-8", errors="ignore")
    if with_text:
        forms.add(with_text)
    if any(form and form in text for form in forms for text in fixed):
        raise ValueError(
            "this rule would send the signing secret itself: it stands in the text before "
            "the signature or in a header's name. A rule sends the signature, never the secret"
        )
    return SigningRule(
        algorithm=algorithm,
        parts=parts,
        separator=separator,
        header=header,
        encoding=encoding,
        prefix=prefix,
        timestamp_header=names["timestamp_header"],
        timestamp_format=timestamp_format,
        nonce_header=names["nonce_header"],
        body_hash_header=names["body_hash_header"],
        secret_encoding=secret_encoding,
        key=key,
    )


def _timestamp(now: datetime, how: str) -> str:
    if how == "unix_ms":
        return str(int(now.timestamp() * 1000))
    if how == "iso8601":
        return now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return str(int(now.timestamp()))


def canonical(
    rule: SigningRule, method: str, url: str, body: bytes | None, timestamp: str, nonce: str
) -> str:
    """The text ``rule`` signs for one request."""
    parts = urlsplit(url)
    values = {
        "method": method.upper(),
        "path": parts.path or "/",
        "query": parts.query,
        "body_hash": hashlib.sha256(body or b"").hexdigest(),
        "timestamp": timestamp,
        "nonce": nonce,
    }
    return SEPARATORS[rule.separator].join(values[part] for part in rule.parts)


def sign(
    rule: SigningRule,
    method: str,
    url: str,
    body: bytes | None = None,
    *,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    make_nonce: Callable[[], str] = lambda: secrets.token_hex(16),
) -> dict[str, str]:
    """The headers ``rule`` adds to one request: the signature, and the
    timestamp, the nonce and the body's hash where the rule sends them."""
    timestamp = _timestamp(now(), rule.timestamp_format)
    nonce = make_nonce() if rule.nonce_header else ""
    text = canonical(rule, method, url, body, timestamp, nonce)
    mac = hmac.new(rule.key, text.encode("utf-8"), ALGORITHMS[rule.algorithm]).digest()
    written = mac.hex() if rule.encoding == "hex" else base64.b64encode(mac).decode("ascii")
    headers = {rule.header: rule.prefix + written}
    if rule.timestamp_header:
        headers[rule.timestamp_header] = timestamp
    if rule.nonce_header:
        headers[rule.nonce_header] = nonce
    if rule.body_hash_header:
        headers[rule.body_hash_header] = hashlib.sha256(body or b"").hexdigest()
    return headers
