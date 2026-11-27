"""Credentials that can be told by their shape, wherever they are written: in
an app's code and assets (app/apk/content.py) or in the pages and scripts a
site serves (app/scanning/checks.py).

Two things are kept here, so that both engines agree on what a credential is
and how bad it is to publish one:

  - :data:`SECRET_PATTERNS` — byte patterns, run on a file as it is (a string
    in a DEX file, a shared library or a JavaScript bundle is its bytes);
  - :data:`RULES` — what each kind is called, how it is rated, what its holder
    can do and what to do about it.

Every pattern is anchored on a literal a real credential must contain, so a
file is only searched with a pattern it could match. A match is a *shape*, not
a proof: a human confirms, and the value itself is never stored — only
:func:`mask`'s few characters of it.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from app.enums import Confidence, Severity

_UPPER_DIGIT = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_ALNUM = _UPPER_DIGIT + b"abcdefghijklmnopqrstuvwxyz"
_TOKEN = _ALNUM + b"_-"
_DIGITS = b"0123456789"


@dataclass(frozen=True)
class SecretPattern:
    kind: str
    anchors: tuple[bytes, ...]  # literal(s) one of which must be present
    regex: re.Pattern[bytes]
    # Bytes that may not stand right before a match: it would then be the
    # middle of a longer word. Checked in code, not as a lookbehind, because
    # in a string table the byte before a string is its length — and a
    # SendGrid key is 69 characters long, which reads as the letter "E".
    not_after: bytes = b""
    # A second look at a match the shape alone does not settle (a token whose
    # payload says what it grants). False drops the match.
    accept: Callable[[bytes], bool] | None = None
    # The part of a match that differs from one credential to the next, where
    # taking the anchors out of it does not leave just that: a key's body
    # after its header, a webhook's last segment.
    secret_part: re.Pattern[bytes] | None = None


def _jwt_claims(token: bytes) -> dict:
    """The claims of a JSON Web Token, read without verifying it ({} when the
    middle part is not JSON)."""
    parts = token.split(b".")
    if len(parts) != 3:
        return {}
    body = parts[1] + b"=" * (-len(parts[1]) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(body))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return {}
    return claims if isinstance(claims, dict) else {}


def _is_service_role(token: bytes) -> bool:
    """Supabase issues two keys of the same shape: the ``anon`` key belongs in
    a client and is harmless; the ``service_role`` key bypasses row-level
    security. Only the claims tell them apart."""
    return _jwt_claims(token).get("role") == "service_role"


_PEM_BREAK = rb"(?:\\r|\\n|[\r\n \t])"
SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        "private_key",
        (b"PRIVATE KEY-----", b"PRIVATE KEY BLOCK-----"),
        # A key body must follow: the bare header is how parsing code names it.
        # Between the header and the body an encrypted PEM key states its
        # cipher, and a PGP block its version — a passphrase-protected key
        # shipped with the code that opens it is a published key all the same.
        re.compile(
            rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
            + _PEM_BREAK
            + rb"{0,8}(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset): "
            rb"[^\r\n\\]{0,160}" + _PEM_BREAK + rb"{1,8}){0,4}[A-Za-z0-9+/]{40,}"
        ),
        secret_part=re.compile(rb"[A-Za-z0-9+/]{40,}\Z"),
    ),
    SecretPattern(
        "aws_access_key",
        (b"AKIA", b"ASIA"),
        re.compile(rb"(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
        _UPPER_DIGIT,
    ),
    SecretPattern(
        "google_api_key", (b"AIza",), re.compile(rb"AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])")
    ),
    SecretPattern(
        "fcm_server_key",
        (b":APA91b",),
        re.compile(rb"AAAA[A-Za-z0-9_\-]{7}:APA91b[A-Za-z0-9_\-]{100,200}"),
    ),
    SecretPattern(
        "slack_token",
        (b"xox", b"xapp-"),
        # Bot, user and legacy tokens; the rotating ones (xoxe.xoxp-1-…, and
        # their refresh tokens xoxe-1-…); and app-level tokens.
        re.compile(
            rb"(?:xox[baprs]-[0-9]{8,}-[0-9A-Za-z\-]{10,80}"
            rb"|xoxe(?:\.xox[bp])?-[0-9]-[A-Za-z0-9]{60,200}"
            rb"|xapp-[0-9]-[A-Z0-9]{8,14}-[0-9]{8,}-[a-f0-9]{32,64})"
        ),
        _ALNUM,
    ),
    SecretPattern(
        "slack_webhook",
        (b"hooks.slack.com/services/",),
        re.compile(
            rb"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}"
        ),
        secret_part=re.compile(rb"[A-Za-z0-9]{20,}\Z"),
    ),
    SecretPattern(
        "stripe_secret_key",
        (b"k_live_",),
        re.compile(rb"[sr]k_live_[0-9A-Za-z]{20,}"),
        _ALNUM,
    ),
    SecretPattern(
        "github_token",
        (b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github_pat_"),
        re.compile(rb"(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,90})"),
        _ALNUM,
    ),
    SecretPattern(
        "gitlab_token",
        (b"glpat-",),
        re.compile(rb"glpat-[A-Za-z0-9_\-]{20,64}"),
        _ALNUM,
    ),
    SecretPattern(
        "sendgrid_key",
        (b"SG.",),
        re.compile(rb"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
        _ALNUM,
    ),
    SecretPattern(
        "openai_api_key",
        (b"sk-proj-", b"sk-svcacct-", b"sk-admin-", b"T3BlbkFJ"),
        # Project, service-account and admin keys; and the older form, which
        # carries a fixed marker in its middle.
        re.compile(
            rb"sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,200}"
            rb"|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"
        ),
        _TOKEN,
    ),
    SecretPattern(
        "anthropic_api_key",
        (b"sk-ant-",),
        re.compile(rb"sk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_\-]{80,120}"),
        _TOKEN,
        secret_part=re.compile(rb"(?<=[0-9]{2}-)[A-Za-z0-9_\-]{80,120}\Z"),
    ),
    SecretPattern(
        "telegram_bot_token",
        (b":AA",),
        re.compile(rb"[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}(?![A-Za-z0-9_\-])"),
        _DIGITS,
        secret_part=re.compile(rb"[A-Za-z0-9_\-]{33}\Z"),
    ),
    SecretPattern(
        "google_oauth_secret",
        (b"GOCSPX-",),
        re.compile(rb"GOCSPX-[A-Za-z0-9_\-]{28}(?![A-Za-z0-9_\-])"),
        _TOKEN,
    ),
    SecretPattern(
        "azure_storage_key",
        (b"AccountKey=",),
        # A storage account key is 64 bytes, which is 86 characters and "==".
        re.compile(rb"AccountKey=[A-Za-z0-9+/]{86}=="),
    ),
    SecretPattern(
        "square_secret",
        (b"sq0csp-", b"sq0atp-"),
        re.compile(rb"sq0(?:csp-[0-9A-Za-z_\-]{43}|atp-[0-9A-Za-z_\-]{22})(?![0-9A-Za-z_\-])"),
        _ALNUM,
    ),
    SecretPattern(
        "shopify_token",
        (b"shpat_", b"shpss_", b"shpca_", b"shppa_"),
        re.compile(rb"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}(?![a-fA-F0-9])"),
        _ALNUM,
    ),
    SecretPattern(
        "braintree_access_token",
        (b"access_token$production$",),
        re.compile(rb"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}"),
    ),
    SecretPattern(
        "digitalocean_token",
        (b"dop_v1_", b"doo_v1_", b"dor_v1_"),
        re.compile(rb"do[opr]_v1_[a-f0-9]{64}"),
        _ALNUM,
    ),
    SecretPattern(
        "npm_token",
        (b"npm_",),
        re.compile(rb"npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"),
        _TOKEN,
    ),
    SecretPattern(
        "mapbox_secret_token",
        (b"sk.eyJ",),
        # pk.… is the public token every map page carries; sk.… is the secret one.
        re.compile(rb"sk\.eyJ[A-Za-z0-9_\-]{40,400}\.[A-Za-z0-9_\-]{20,60}"),
        _ALNUM,
    ),
    SecretPattern(
        "supabase_service_key",
        (b".eyJ",),
        # A token's first part is its short header: bounded tightly, since
        # this pattern is tried wherever "eyJ" stands.
        re.compile(
            rb"eyJ[A-Za-z0-9_\-]{10,80}\.eyJ[A-Za-z0-9_\-]{20,1000}\.[A-Za-z0-9_\-]{20,200}"
        ),
        _TOKEN + b".",
        _is_service_role,
    ),
    SecretPattern(
        "url_credentials",
        (b"://",),
        # A web address, or the connection string of a database, a cache, a
        # message broker or a file server; the user may be empty (Redis has
        # none, and a token is sometimes given as the password alone).
        re.compile(
            rb"(?:https?|ftps?|sftp|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|rediss?|amqps?)"
            rb"://[A-Za-z0-9._%+\-]{0,64}:[^@\s/\"'<>\x00-\x1f]{1,64}@"
            # A name with a TLD, an IPv4 address, or a bare name on an
            # internal network.
            rb"(?:[A-Za-z0-9.\-]{1,200}\.[A-Za-z]{2,24}|\d{1,3}(?:\.\d{1,3}){3}"
            rb"|[A-Za-z0-9][A-Za-z0-9\-]{1,62})(?![A-Za-z0-9\-])"
        ),
    ),
)
PATTERN_BY_KIND: dict[str, SecretPattern] = {p.kind: p for p in SECRET_PATTERNS}

# Documentation samples that ship inside SDKs, READMEs and tutorials: words
# written where the key goes (any letter case), long enough that no issued
# key spells one by chance…
_PLACEHOLDERS = (
    b"example",
    b"placeholder",
    b"changeme",
    b"replaceme",
    b"yoursecret",
    b"yourkey",
    b"yourtoken",
    b"yourapikey",
)
# …the keys vendors print in their own documentation…
_DOCUMENTED_SAMPLES = (
    b"AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",  # Google Maps Platform's guides
    b"xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",  # Slack's API pages
)
# …and a key that is one character over and over (sk_live_xxxxxxxxxxxxxxxxxxxxxxxx,
# AKIAXXXXXXXXXXXXXXXX, Slack's …/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX).
# An issued key is random: the shortest of them, sixteen characters long, has
# fewer than this many different ones about once in forty million.
MIN_DISTINCT = 6
# For a credential in a URL the sample is the user and password, or the host:
# a real password for db.myexampleshop.com is not a sample.
_PLACEHOLDER_USERS = frozenset({b"user", b"username", b"usr", b"login", b"name", b"foo"})
_PLACEHOLDER_PASSWORDS = frozenset(
    {b"pass", b"password", b"passwd", b"pwd", b"secret", b"token", b"bar"}
)
# "yourpassword", "your_token", "your-api-key": nobody's password, whoever the user is.
_YOUR = re.compile(rb"your[_\-]?(?:password|passwd|pass|pwd|secret|token|api[_\-]?key|key)\Z")
_PLACEHOLDER_HOSTS = (b"example.com", b"example.org", b"example.net", b"example", b"localhost")


def mask(value: bytes) -> str:
    """Enough of a credential to find it again, and no more."""
    text = value.decode("utf-8", "replace")
    if text.startswith("-----BEGIN"):
        # The header line only; none of the key.
        return "-----" + text.split("-----", 2)[1] + "----- …"
    if "://" in text and "@" in text:
        # scheme://user:••••@host — and a long user name is a token (an API
        # key sent as the user, with "x" for a password), so it is cut too.
        head, _, host = text.rpartition("@")
        scheme, _, creds = head.partition("://")
        user = creds.split(":", 1)[0]
        if len(user) > 16:
            user = f"{user[:4]}…({len(user)} characters)"
        return f"{scheme}://{user}:••••@{host}"
    keep = 6 if len(text) > 16 else 3
    return f"{text[:keep]}…{text[-2:]} ({len(text)} characters)"


def _secret_part(kind: str, value: bytes) -> bytes:
    """What of a match was issued, and not written by the kind: the match
    without its prefix and markers."""
    pattern = PATTERN_BY_KIND.get(kind)
    if pattern is None:
        return value
    if pattern.secret_part is not None:
        m = pattern.secret_part.search(value)
        return m.group(0) if m is not None else value
    for anchor in pattern.anchors:
        value = value.replace(anchor, b"")
    return value


def is_sample(kind: str, value: bytes) -> bool:
    """A documentation sample, not a credential of this app's."""
    if kind != "url_credentials":
        lowered = value.lower()
        return (
            any(p in lowered for p in _PLACEHOLDERS)
            or any(sample in value for sample in _DOCUMENTED_SAMPLES)
            or len(set(_secret_part(kind, value))) < MIN_DISTINCT
        )
    head, _, host = value.rpartition(b"@")
    userinfo = head.partition(b"://")[2].lower()
    host = host.lower()
    user, _, password = userinfo.partition(b":")
    if len(password) < 3 and len(user) < 16:
        # "a:b@c" is a format, not a login. A long user with a one-letter
        # password is an API key sent as the user name, and is one.
        return True
    if (len(password) >= 3 and len(set(password)) == 1) or _YOUR.match(password):
        return True  # "xxxxxxxx", "********", "yourpassword"
    if user in _PLACEHOLDER_USERS and password in _PLACEHOLDER_PASSWORDS:
        return True  # "user:pass", "username:password"
    return any(host == h or host.endswith(b"." + h) for h in _PLACEHOLDER_HOSTS)


def word_before(data: bytes, start: int, end: int, not_after: bytes) -> bool:
    """Is the match at ``start`` the tail of a longer word? The byte before it
    is one of ``not_after`` — unless that byte is the length a string table
    writes in front of each string (DEX, and resources.arsc in either
    encoding): then the string of that length ends, with its terminator,
    at or after the match."""
    if start == 0 or data[start - 1] not in not_after:
        return False
    lengths = [data[start - 1]]
    if start >= 2 and data[start - 2] & 0x80:
        # resources.arsc writes a UTF-8 length of 128 or more in two bytes.
        lengths.append(((data[start - 2] & 0x7F) << 8) | data[start - 1])
    for length in lengths:
        stop = start + length
        if end <= stop < len(data) and data[stop] == 0 and data.find(b"\x00", start, stop) == -1:
            return False  # a length prefix: the match starts a string
    return True


def find(data: bytes) -> Iterator[tuple[str, bytes]]:
    """(kind, value) for every credential-shaped string in ``data``, samples
    and the tails of longer words left out. The value is for :func:`mask`;
    it must not be stored or shown."""
    for pattern in SECRET_PATTERNS:
        if not any(a in data for a in pattern.anchors):
            continue
        for m in pattern.regex.finditer(data):
            value = m.group(0)
            if pattern.not_after and word_before(data, m.start(), m.end(), pattern.not_after):
                continue
            if is_sample(pattern.kind, value):
                continue
            if pattern.accept is not None and not pattern.accept(value):
                continue
            yield pattern.kind, value


def carries_secret(text: bytes) -> bool:
    """Is part of this text itself a credential — a Slack webhook, say, whose
    path is the secret? (A user and password in front of a host are judged
    where URLs are read.)"""
    return any(
        p.kind != "url_credentials"
        and any(a in text for a in p.anchors)
        and (m := p.regex.search(text)) is not None
        and (p.accept is None or p.accept(m.group(0)))
        for p in SECRET_PATTERNS
    )


# ── What each kind is, and what publishing one costs ─────────────────────────


@dataclass(frozen=True)
class SecretRule:
    label: str
    severity: Severity
    confidence: Confidence
    cvss: str
    risk: str
    fix: str


_C_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"
# High, not Critical: what the holder can do depends on what the credential
# was scoped to, which the file does not say (AC:H).
_C_HIGH = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
_C_MED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
_C_LOW = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"

RULES: dict[str, SecretRule] = {
    "private_key": SecretRule(
        "private key",
        Severity.HIGH,
        Confidence.MEDIUM,
        _C_HIGH,
        "Whatever that key signs or decrypts — API requests, tokens, stored data — can be "
        "forged or read by anyone who has the file. A key that is encrypted with a "
        "passphrase is no safer when the passphrase ships alongside it.",
        "Generate keys on the device in the Android Keystore, or keep the private half on your "
        "server. Replace this key: it has been published.",
    ),
    "aws_access_key": SecretRule(
        "AWS access key ID",
        Severity.HIGH,
        Confidence.MEDIUM,
        _C_HIGH,
        "An access key ID is half of a long-lived AWS credential, and the secret half is "
        "usually stored next to it. With both, anyone can act in the AWS account as that "
        "identity.",
        "Deactivate the key in IAM and look at what it was used for. Give the app short-lived, "
        "narrowly scoped credentials at run time instead (Amazon Cognito identity pools, or "
        "pre-signed URLs issued by your backend).",
    ),
    "google_api_key": SecretRule(
        "Google API key",
        Severity.LOW,
        Confidence.HIGH,
        _C_LOW,
        "A Google API key in an app is expected for some services (Maps, Firebase) and is not "
        "secret, but an unrestricted one can be copied and used from anywhere, for any enabled "
        "API, on your bill and quota.",
        "In Google Cloud Console restrict the key to this app (package name and signing "
        "certificate SHA-1) and to the APIs it needs. Keys for server-side APIs do not belong "
        "in the app at all: call those from your backend.",
    ),
    "fcm_server_key": SecretRule(
        "Firebase Cloud Messaging server key",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The server key lets its holder send push notifications to every user of the app, "
        "with any content.",
        "Delete the key in the Firebase console and send messages only from your server, using "
        "the HTTP v1 API with a service account. An app needs no server key to receive messages.",
    ),
    "slack_token": SecretRule(
        "Slack token",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The token acts in a Slack workspace with the permissions it was issued: reading "
        "channels, posting, sometimes more.",
        "Revoke the token in Slack and move whatever used it behind your backend.",
    ),
    "slack_webhook": SecretRule(
        "Slack incoming-webhook URL",
        Severity.MEDIUM,
        Confidence.HIGH,
        _C_MED,
        "Anyone with the URL can post messages into that Slack channel, as the integration.",
        "Revoke the webhook in Slack and post through your backend instead.",
    ),
    "stripe_secret_key": SecretRule(
        "Stripe live secret key",
        Severity.CRITICAL,
        Confidence.HIGH,
        _C_CRITICAL,
        "A live secret (or restricted) key can read customers and payments and create charges "
        "and refunds in the Stripe account.",
        "Roll the key in the Stripe dashboard now. An app only ever needs the publishable key "
        "(pk_live_…); everything else is called from your server.",
    ),
    "github_token": SecretRule(
        "GitHub token",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The token reads — and depending on its scopes writes — the repositories its owner can "
        "reach, which usually includes source code and more secrets.",
        "Revoke the token on GitHub and check the audit log for use you do not recognise.",
    ),
    "gitlab_token": SecretRule(
        "GitLab access token",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The token acts on GitLab as the person or project it was issued for: reading — and "
        "depending on its scopes writing — source code, pipelines and their variables.",
        "Revoke the token in GitLab and review what it was used for.",
    ),
    "sendgrid_key": SecretRule(
        "SendGrid API key",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The key sends email as your domain, and depending on its scopes reads contact lists.",
        "Delete the key in SendGrid and send mail from your backend.",
    ),
    "openai_api_key": SecretRule(
        "OpenAI API key",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The key calls the OpenAI API on the account's bill and, depending on its scope, reads "
        "the files, assistants and usage of the organisation behind it.",
        "Revoke the key in the OpenAI dashboard and call the API from your backend, which can "
        "authenticate the user and limit what each one spends.",
    ),
    "anthropic_api_key": SecretRule(
        "Anthropic API key",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The key calls the Anthropic API on the account's bill; an admin key also manages the "
        "organisation's members and keys.",
        "Revoke the key in the Anthropic Console and call the API from your backend, which "
        "can authenticate the user and limit what each one spends.",
    ),
    "telegram_bot_token": SecretRule(
        "Telegram bot token",
        Severity.HIGH,
        Confidence.MEDIUM,
        _C_HIGH,
        "The token is the bot: its holder reads every message sent to it and writes to every "
        "chat it is in, as the bot.",
        "Revoke the token with @BotFather and have your backend talk to Telegram.",
    ),
    "google_oauth_secret": SecretRule(
        "Google OAuth client secret",
        Severity.MEDIUM,
        Confidence.HIGH,
        _C_MED,
        "With the client ID next to it, the secret lets anyone present themselves to Google as "
        "this application: to exchange stolen authorisation codes, or to ask users for consent "
        "under its name.",
        "Reset the secret in Google Cloud Console. A client that ships to users (an app, a "
        "single-page site) should be registered as a public client and use PKCE, which needs "
        "no secret; keep confidential clients on your server.",
    ),
    "azure_storage_key": SecretRule(
        "Azure Storage account key",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "An account key gives full control of the storage account: every container, queue and "
        "table in it can be read, changed and deleted.",
        "Rotate the account key in the Azure portal. Hand clients a short-lived shared access "
        "signature for the one container they need, issued by your backend.",
    ),
    "square_secret": SecretRule(
        "Square secret or access token",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The credential acts in the Square seller account: payments, refunds, customers and "
        "orders.",
        "Replace the credential in the Square developer dashboard and call Square from your "
        "server only.",
    ),
    "shopify_token": SecretRule(
        "Shopify access token",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The token calls the shop's Admin API with the scopes it was granted: orders, customers "
        "and their personal data, products.",
        "Revoke the token (uninstall or rotate the app's credentials in the Shopify admin) and "
        "call the Admin API from your backend. A storefront needs only the Storefront API's "
        "public token.",
    ),
    "braintree_access_token": SecretRule(
        "Braintree production access token",
        Severity.CRITICAL,
        Confidence.HIGH,
        _C_CRITICAL,
        "A production access token acts as the merchant: it can create transactions and "
        "refunds and read customers' payment records.",
        "Revoke the token in the Braintree control panel now. A client only ever needs a client "
        "token or a tokenization key; everything else is called from your server.",
    ),
    "digitalocean_token": SecretRule(
        "DigitalOcean token",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The token manages the DigitalOcean account behind it: servers, databases, storage and "
        "DNS.",
        "Revoke the token in the DigitalOcean control panel and look at the account's recent "
        "activity.",
    ),
    "npm_token": SecretRule(
        "npm access token",
        Severity.HIGH,
        Confidence.HIGH,
        _C_HIGH,
        "The token reads the owner's private packages and, unless it is read-only, publishes "
        "new versions of their packages — code that everything depending on them then installs.",
        "Revoke the token on npmjs.com and check the publish history of the packages it could "
        "write.",
    ),
    "mapbox_secret_token": SecretRule(
        "Mapbox secret token",
        Severity.MEDIUM,
        Confidence.HIGH,
        _C_MED,
        "A secret (sk.) token carries scopes a public one cannot have: managing the account's "
        "tokens, styles, tilesets and uploads.",
        "Delete the token in the Mapbox account and give the client a public (pk.) token "
        "restricted to the URLs it is used from.",
    ),
    "supabase_service_key": SecretRule(
        "Supabase service-role key",
        Severity.CRITICAL,
        Confidence.HIGH,
        _C_CRITICAL,
        "The service-role key bypasses row-level security: its holder reads and writes every "
        "row of every table in the project, and manages its users.",
        "Rotate the project's JWT secret in the Supabase dashboard (which replaces both keys) "
        "and use the service-role key on your server only. A client gets the anon key, with "
        "row-level security policies deciding what it may see.",
    ),
    # Found by the web scanner alone (app/scanning/checks.py): a name in a
    # script that ends in "password", given a value there.
    "script_password": SecretRule(
        "password",
        Severity.MEDIUM,
        Confidence.LOW,
        _C_MED,
        'A name that ends in "password" is given a value in the script. If it is an '
        "account's — a test account's, a service's — anyone who reads the file can sign in "
        "with it. (A shape, not a proof: check what it is the password of.)",
        "Take the password out of what is sent to the browser, and change it: it has been "
        "published.",
    ),
    "url_credentials": SecretRule(
        "credentials in a URL",
        Severity.MEDIUM,
        Confidence.LOW,
        _C_MED,
        "A user name and password are written into a URL. If that URL is real, the account "
        "is open to everyone who can read this file. (Library sample URLs match too: check "
        "where each one is from.)",
        "Remove the credentials, change the password, and have the app authenticate as its "
        "user, or through your backend.",
    ),
}
