"""The credential catalogue and the redactor: what is a placeholder and what is
a key, that the redactor masks every kind the catalogue reports, and that
neither can be slowed by the text it is given.

Every key here is made up at run time from a seeded generator, in pieces: none
is a credential of anything, and none should read as one to a scanner looking
at this repository."""

import base64
import json
import random
import string
import time

import pytest

from app import redaction, secret_patterns
from app.scanning.normalize import redact as evidence_redact

_ALNUM = string.ascii_letters + string.digits
_UPPER = string.ascii_uppercase + string.digits
_HEX = "0123456789abcdef"


def _rng(seed: int) -> random.Random:
    return random.Random(seed)  # noqa: S311 — a fixed seed for made-up keys, not a secret


def _r(rng: random.Random, n: int, alphabet: str = _ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _jwt(rng: random.Random, claims: dict) -> str:
    def part(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.{_r(rng, 43, _ALNUM + '-_')}"


def _b64(rng: random.Random, n: int) -> str:
    return base64.b64encode(rng.randbytes(n)).decode()


def realistic(seed: int) -> dict[str, str]:
    """One credential of every kind in the catalogue, random as an issued one is."""
    rng = _rng(seed)
    url = _ALNUM + "-_"
    return {
        "private_key": "-----BEGIN RSA PRIVATE KEY-----\n" + _b64(rng, 48) + "\n" + _b64(rng, 48),
        "aws_access_key": "AKIA" + _r(rng, 16, string.ascii_uppercase + "234567"),
        "google_api_key": "AIza" + "Sy" + _r(rng, 33, url),
        "fcm_server_key": "AAAA" + _r(rng, 7, url) + ":APA91b" + _r(rng, 140, url),
        "slack_token": "xoxb-"
        + _r(rng, 12, string.digits)
        + "-"
        + _r(rng, 13, string.digits)
        + "-"
        + _r(rng, 24),
        "slack_webhook": "https://hooks.slack.com/services/T"
        + _r(rng, 8, _UPPER)
        + "/B"
        + _r(rng, 10, _UPPER)
        + "/"
        + _r(rng, 24),
        "stripe_secret_key": "sk_live_" + _r(rng, 24),
        "github_token": "ghp_" + _r(rng, 36),
        "gitlab_token": "glpat-" + _r(rng, 20, url),
        "sendgrid_key": "SG." + _r(rng, 22, url) + "." + _r(rng, 43, url),
        "openai_api_key": "sk-" + _r(rng, 20) + "T3BlbkFJ" + _r(rng, 20),
        "anthropic_api_key": "sk-ant-api03-" + _r(rng, 93, url) + "AA",
        "telegram_bot_token": _r(rng, 10, "123456789") + ":AA" + _r(rng, 33, url),
        "google_oauth_secret": "GOCSPX-" + _r(rng, 28, url),
        "azure_storage_key": "AccountKey=" + _b64(rng, 64),
        "square_secret": "sq0csp-" + _r(rng, 43, url),
        "shopify_token": "shpat_" + _r(rng, 32, _HEX),
        "braintree_access_token": "access_token$production$"
        + _r(rng, 16, string.ascii_lowercase + string.digits)
        + "$"
        + _r(rng, 32, _HEX),
        "digitalocean_token": "dop_v1_" + _r(rng, 64, _HEX),
        "npm_token": "npm_" + _r(rng, 36),
        "mapbox_secret_token": "sk.eyJ1Ijoi" + _r(rng, 60) + "." + _r(rng, 22, url),
        "supabase_service_key": _jwt(
            rng, {"iss": "supabase", "ref": _r(rng, 20), "role": "service_role"}
        ),
        "url_credentials": f"https://deploy:{_r(rng, 16)}@git.internal.corp",
    }


def kinds(text: str) -> list[str]:
    return [kind for kind, _ in secret_patterns.find(text.encode())]


# ── Placeholders are not credentials; credentials are not placeholders ───────

PLACEHOLDERS = [
    "sk_live_" + "x" * 24,
    "rk_live_" + "0" * 24,
    "ghp_" + "x" * 36,
    "ghp_" + "0" * 36,
    "github_pat_" + "X" * 82,
    "AKIA" + "X" * 16,
    "AKIA" + "0" * 16,
    # The sample in Slack's own documentation.
    "https://hooks.slack.com/services/T00000000/B00000000/" + "X" * 24,
    "xoxb-000000000000-000000000000-" + "x" * 24,
    "SG." + "x" * 22 + "." + "x" * 43,
    "glpat-" + "x" * 20,
    "AIzaSy" + "X" * 33,
    "sk-proj-" + "x" * 48,
    "sk-" + "x" * 20 + "T3BlbkFJ" + "x" * 20,
    "sk-ant-api03-" + "X" * 95,
    "123456789:AA" + "x" * 33,
    "GOCSPX-" + "x" * 28,
    "AccountKey=" + "A" * 86 + "==",
    "sq0csp-" + "x" * 43,
    "shpat_" + "0" * 32,
    "dop_v1_" + "0" * 64,
    "npm_" + "x" * 36,
    "-----BEGIN PRIVATE KEY-----\n" + "A" * 64,
    "AAAAxxxxxxx:APA91b" + "x" * 120,
    # Words where the key goes.
    "sk_live_" + "yoursecretkeygoeshere123",
    "sk_live_" + "REPLACEMEwithYourLiveKey",
    "ghp_" + "PLACEHOLDERplaceholderPLACEHOLDER123",
    "glpat-" + "ChangeMe-ChangeMe-12",
    # The keys vendors print in their documentation.
    "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",
    "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
    "AKIAIOSFODNN7" + "EXAMPLE",
]
PLACEHOLDER_URLS = [
    "https://username:yourpassword@api.corp.net",
    "https://admin:your_password@db.corp.net",
    "postgres://app:your-password@db.corp.net:5432/app",
    "https://user:pass@api.corp.net",
    "https://username:password@api.corp.net",
    "https://user:secret@api.corp.net",
    "https://login:passwd@api.corp.net",
    "mysql://user:password@db.corp.net/shop",
    "https://deploy:xxxxxxxx@git.corp.net",
    "https://deploy:********@git.corp.net",
    "redis://:yourpassword@cache.corp.net:6379",
    "https://bob:hunter2pw@docs.example.com/",  # a sample host
    "mongodb://admin:Sup3rS3cret@localhost:27017",
]


@pytest.mark.parametrize("text", PLACEHOLDERS + PLACEHOLDER_URLS)
def test_a_placeholder_is_not_reported(text: str) -> None:
    """These were each reported — High or Critical, with high confidence."""
    for wrapped in (text, f'key = "{text}"\n', f"<code>{text}</code>"):
        assert kinds(wrapped) == [], wrapped


def test_no_realistic_key_is_taken_for_a_placeholder() -> None:
    for seed in range(300):
        for kind, value in realistic(seed).items():
            assert kinds(f'cfg = "{value}";') == [kind], (seed, kind, value)
            assert not secret_patterns.is_sample(kind, value.encode())


def test_the_part_that_was_issued_is_what_is_judged() -> None:
    part = secret_patterns._secret_part
    assert part("stripe_secret_key", b"sk_live_abc") == b"sabc"
    assert part("aws_access_key", b"AKIAABCDEFGHIJKLMNOP") == b"ABCDEFGHIJKLMNOP"
    hook = b"https://hooks.slack.com/services/T0AB12CD3/B0AB12CD3EF/abcdefghij0123456789ABCD"
    assert part("slack_webhook", hook) == b"abcdefghij0123456789ABCD"
    assert part("telegram_bot_token", b"123456789:AA" + b"q" * 33) == b"q" * 33
    assert part("anthropic_api_key", b"sk-ant-api03-" + b"Z" * 90) == b"Z" * 90
    key = b"-----BEGIN PRIVATE KEY-----\n" + b"M" * 64
    assert part("private_key", key) == b"M" * 64
    # The kinds' own interface is unchanged.
    assert {p.kind for p in secret_patterns.SECRET_PATTERNS} == set(secret_patterns.RULES)
    assert secret_patterns.PATTERN_BY_KIND["npm_token"].secret_part is None


def test_a_real_login_in_a_url_is_still_one() -> None:
    for url in (
        "https://deploy:S3cr3tPw@registry.myexampleshop.com/v2/",
        "http://admin:hunter22@10.1.2.3/",
        "https://admin:password1@intranet.corp.net/",  # a poor password is still one
        "https://backup:changeme@files.corp.net/",  # and so is a default one
        "https://root:toor@db.corp.net/",
        "https://" + "9f8e7d6c5b4a39281706f5e4d3c2b1a0" + ":X@acme.freshdesk.com/api/v2/tickets",
    ):
        assert kinds(url) == ["url_credentials"], url


# ── Passwords in connection strings ──────────────────────────────────────────


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        ("mongodb+srv://admin:{pw}@cluster0.ab1cd.mongodb.net/prod", "mongodb+srv://admin:••••@"),
        ("mongodb://admin:{pw}@db1.corp.net:27017/app", "mongodb://admin:••••@db1.corp.net"),
        ("postgres://app:{pw}@db.internal.corp:5432/app", "postgres://app:••••@db.internal.corp"),
        ("postgresql://app:{pw}@10.0.3.7/app", "postgresql://app:••••@10.0.3.7"),
        ("mysql://shop:{pw}@db.corp.net/shop", "mysql://shop:••••@db.corp.net"),
        ("redis://:{pw}@cache.internal.corp:6379/0", "redis://:••••@cache.internal.corp"),
        ("rediss://default:{pw}@cache.corp.net:6380", "rediss://default:••••@cache.corp.net"),
        ("amqp://svc:{pw}@mq.corp.net:5672/vhost", "amqp://svc:••••@mq.corp.net"),
        ("amqps://svc:{pw}@mq.corp.net:5671/vhost", "amqps://svc:••••@mq.corp.net"),
        ("ftp://backup:{pw}@files.corp.net/", "ftp://backup:••••@files.corp.net"),
        ("https://:{pw}@api.corp.net/", "https://:••••@api.corp.net"),
    ],
)
def test_a_password_in_a_connection_string_is_found_and_masked(url: str, shown: str) -> None:
    password = _r(_rng(11), 16)
    text = f'const dsn = "{url.format(pw=password)}";'
    found = list(secret_patterns.find(text.encode()))
    assert [kind for kind, _ in found] == ["url_credentials"]
    masked = secret_patterns.mask(found[0][1])
    assert masked.startswith(shown) and password not in masked
    # And neither stored evidence nor model input keeps the password.
    for cleaned in (evidence_redact(text), redaction.redact(text).text):
        assert password not in cleaned and "[REDACTED:url_password]" in cleaned


def test_what_only_looks_like_a_connection_string_is_left_alone() -> None:
    for text in (
        "http://localhost:3000/path?email=a@b.com",
        "https://cdn.jsdelivr.net/npm/pkg@1.2.3/x.js",
        "https://fonts.googleapis.com/css2?family=Inter:wght@400;700",
        "postgres://db.corp.net:5432/app",
        "redis://cache.corp.net:6379/0",
        "mongodb://${user}:${password}@host.corp.net/",
        "ftp://files.corp.net/pub/readme@2024.txt",
        "webpack://app:./src/index.js@1",
    ):
        assert kinds(text) == [], text


def test_http_url_credentials_are_masked_as_before() -> None:
    text = "see https://deploy:Sup3rS3cret@git.internal.corp/repo.git for the source"
    expected = (
        "see https://deploy:[REDACTED:url_password]@git.internal.corp/repo.git for the source"
    )
    assert evidence_redact(text) == expected
    assert redaction.redact(text).text == expected
    assert redaction.redact(text).hits == {"url_password": 1}
    # A token given as the user name is the credential, and goes too.
    token = _r(_rng(5), 40)
    cleaned = evidence_redact(f"git clone https://{token}:x-oauth-basic@github.com/org/repo.git")
    assert token not in cleaned and "@github.com/org/repo.git" in cleaned


# ── The redactor knows every kind the catalogue reports ──────────────────────


@pytest.mark.parametrize(
    "wrap", ["{}", "var x = {};", "Error: bad config {} at line 3", "<p>{}</p>"]
)
def test_no_credential_the_catalogue_reports_survives_redaction(wrap: str) -> None:
    """An Azure storage key, a SendGrid key, a Slack webhook and eight more
    kinds were stored whole in evidence; seven of them also reached a model."""
    for seed in range(20):
        for kind, value in realistic(seed).items():
            line = wrap.format(value)
            for mode, cleaned in (
                ("evidence", evidence_redact(line)),
                ("model", redaction.redact(line).text),
            ):
                left = [
                    k
                    for k, found in secret_patterns.find(cleaned.encode())
                    # A URL keeps its shape; its password is what is masked.
                    if not (k == "url_credentials" and b"[REDACTED:url_password]" in found)
                ]
                assert left == [], (mode, kind, cleaned)
                # No long piece of the secret is left either.
                secret = value.rsplit("@", 1)[0] if kind == "url_credentials" else value
                tail = secret[-12:]
                assert tail not in cleaned, (mode, kind, cleaned)


def test_a_kind_added_to_the_catalogue_is_masked_without_another_rule() -> None:
    by_name = {rule.name: rule for rule in redaction._RULES}
    for pattern in secret_patterns.SECRET_PATTERNS:
        if pattern.kind == "url_credentials":
            continue  # the URL rule keeps scheme, user and host readable
        rule = by_name[f"catalogue_{pattern.kind}"]
        assert rule.kind == pattern.kind
        assert rule.pattern.pattern.encode() == pattern.regex.pattern
        assert rule.name not in redaction.EVIDENCE_SKIP | redaction.MODEL_SKIP
        # The placeholder is one the redactor recognises as its own.
        assert redaction._ONLY_PLACEHOLDER.fullmatch(f"[REDACTED:{pattern.kind}]")
    sample = realistic(1)
    line = f"storage: {sample['azure_storage_key']} hook: {sample['slack_webhook']}"
    result = redaction.redact(line)
    assert result.text == "storage: [REDACTED:azure_storage_key] hook: [REDACTED:slack_webhook]"
    assert result.hits == {"azure_storage_key": 1, "slack_webhook": 1}
    assert evidence_redact(line) == result.text
    # What the older rules mask keeps the name it has always had.
    assert evidence_redact(f"k={sample['aws_access_key']}") == "k=[REDACTED:aws_access_key]"
    assert "[REDACTED:stripe_key]" in evidence_redact(f"x {sample['stripe_secret_key']} y")
    assert evidence_redact(f"x {sample['gitlab_token']} y") == "x [REDACTED:secret] y"


def test_a_private_key_with_no_end_line_is_masked_from_its_begin_line() -> None:
    rng = _rng(9)
    lines = [_b64(rng, 48) for _ in range(6)]
    body = "\n".join(lines)
    cases = {
        "cut short": f"-----BEGIN RSA PRIVATE KEY-----\n{body}",
        "openssh": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n",
        "encrypted": "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
        f"DEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n\n{body}",
        "after parameters": "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n"
        f"-----END EC PARAMETERS-----\n-----BEGIN EC PRIVATE KEY-----\n{body}",
        "escaped in a string": '"-----BEGIN PRIVATE KEY-----\\n' + "\\n".join(lines) + '"',
        "in pieces": "'-----BEGIN PRIVATE KEY-----\\n' +\n  '" + "\\n' +\n  '".join(lines) + "'",
        "a few characters": "-----BEGIN PRIVATE KEY-----\nMIIEvQIB",
    }
    for label, text in cases.items():
        for mode, cleaned in (
            ("evidence", evidence_redact(f"found: {text}")),
            ("model", redaction.redact(f"found: {text}").text),
        ):
            assert "[REDACTED:private_key]" in cleaned, (label, mode, cleaned)
            for line in lines:
                assert line[:20] not in cleaned and line[-20:] not in cleaned, (label, mode)
            assert "MIIEvQIB" not in cleaned
    # A whole block is one placeholder, as before.
    whole = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----"
    assert evidence_redact(f"a {whole} b") == "a [REDACTED:private_key] b"
    # The header on its own is how parsing code names the format: left alone.
    code = 'if (pem.indexOf("-----BEGIN PRIVATE KEY-----") === 0) { parse(pem); }'
    assert evidence_redact(code) == code
    prose = "-----BEGIN PRIVATE KEY-----\nThe key goes above this line."
    assert "goes above this line." in evidence_redact(prose)


# ── Text made to be slow to read ─────────────────────────────────────────────


def test_a_line_of_unclosed_lists_costs_what_its_length_costs() -> None:
    """``"token":[`` with no ``]`` after it, over and over on one line: every
    key read to the end of the line and gave up — a second at 80 kB, and four
    times that for each doubling."""
    for unit in (
        '"token":[',
        '"password": [',
        "'Set-Cookie': [",
        '"sessionId":[',
        '\\"api_key\\":[',
    ):
        text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]
        started = time.perf_counter()
        cleaned = redaction.redact(text, skip=redaction.EVIDENCE_SKIP).text
        assert time.perf_counter() - started < 5.0, unit  # measured: 0.1 to 0.3 s
        assert "[REDACTED:" in cleaned
    # A list is masked as it was: closed, and now also when its line ends first.
    assert evidence_redact('{"tokens": ["abc123", "def456"], "n": 1}') == (
        '{"tokens": [REDACTED:secret], "n": 1}'
    )
    assert evidence_redact('{"tokens": ["abc123", "def4') == '{"tokens": [REDACTED:secret]'
    assert evidence_redact('{"password": "hunter2!", "n": [1, 2]}') == (
        '{"password": "[REDACTED:secret]", "n": [1, 2]}'
    )


def test_the_catalogue_rules_cost_nothing_where_they_cannot_match() -> None:
    text = "plain words, no credential of any kind in them. " * 20_000  # about 1 MB
    started = time.perf_counter()
    assert redaction.redact(text, skip=redaction.EVIDENCE_SKIP).text == text
    assert time.perf_counter() - started < 5.0
    for junk in (
        "-----BEGIN PRIVATE KEY-----" * 30_000,
        "-----BEGIN PRIVATE KEY-----\n" + "A" * 1_000_000,
        ("-----BEGIN PRIVATE KEY-----\nComment: " + "a" * 150 + "\n") * 5_000,
        "AccountKey=" * 90_000,
        "https://hooks.slack.com/services/T" + "A" * 1_000_000,
        "redis://:" * 100_000,
        "mongodb+srv://a:" + "a" * 1_000_000,
    ):
        started = time.perf_counter()
        redaction.redact(junk, skip=redaction.EVIDENCE_SKIP)
        list(secret_patterns.find(junk.encode()))
        assert time.perf_counter() - started < 5.0, junk[:40]
