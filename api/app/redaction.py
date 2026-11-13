"""The one redactor: strip secrets and PII from captured text.

Two callers share these rules, so a secret shape learned here is closed for both:

- the scan engine, before evidence is stored (``app.scanning.normalize``);
- the AI layer, before anything reaches a model (``app.ai.redaction``) — a
  hosted model is an external service, and nothing sensitive should leave the
  deterministic core whatever the provider.

Redaction is deliberately aggressive — a false positive costs a reader a little
context; a false negative leaks a credential.

Each match is replaced with a typed placeholder like ``[REDACTED:bearer_token]``
so the *shape* of the evidence survives, and the caller gets a by-kind count
(never the raw values) for after-the-fact transparency.

Secrets are matched in every form they are captured in: an HTTP header line
(``Authorization: Bearer …``), a ``key=value`` pair, and JSON or other quoted
forms (``{"password": "…"}``, ``"Authorization": "Basic …"``, ``'Cookie': '…'``),
including JSON that has been escaped into a string (``\\"token\\":\\"…\\"``).

The text comes from scanned targets, so every pattern is written to run in time
linear in its input: unbounded runs are anchored with a lookbehind so the engine
cannot retry the same run from each of its characters.

A credential that is told by its own shape (an Azure storage key, a SendGrid
key, a Slack webhook) is masked by the patterns of the credential catalogue
(``app.secret_patterns``) — the ones the scanners report by. A kind added
there is masked here from then on, in stored evidence and in model input alike.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from app import secret_patterns


@dataclass
class RedactionResult:
    text: str
    hits: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.hits.values())


def _mask(kind: str) -> str:
    return f"[REDACTED:{kind}]"


_Repl = str | Callable[[re.Match[str]], str]


@dataclass(frozen=True)
class Rule:
    name: str  # unique; what a caller names to skip a rule
    kind: str  # the placeholder and the key hits are counted under
    pattern: re.Pattern[str]
    repl: _Repl
    # Literals one of which a match must contain: without any of them in the
    # text the pattern is not run at all.
    anchors: tuple[str, ...] = ()


# Rules that need to preserve part of the match (a header name, a URL scheme, a
# key) use a replacement function; the rest are straight substitutions.


def _repl_header(kind: str) -> Callable[[re.Match[str]], str]:
    def _fn(m: re.Match[str]) -> str:
        return f"{m.group('name')}: {_mask(kind)}"

    return _fn


# Set-Cookie attributes: not secret, and the point of a cookie-flags finding.
_COOKIE_ATTRS = frozenset(
    {"path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "priority"}
)
_COOKIE_PAIR = re.compile(r"(?P<k>[^=;,\s]+)=(?P<v>[^;,\r\n]*)")


def _repl_set_cookie(m: re.Match[str]) -> str:
    """Mask each cookie's value; keep its name and attributes (Path, Secure, …)."""

    def _pair(p: re.Match[str]) -> str:
        if p.group("k").lower() in _COOKIE_ATTRS:
            return p.group(0)
        return f"{p.group('k')}={_mask('cookie')}"

    return f"{m.group('name')}: {_COOKIE_PAIR.sub(_pair, m.group('rest'))}"


def _repl_url_creds(m: re.Match[str]) -> str:
    user = m.group("user")
    if len(user) > 16:
        # A user name this long is a token sent as one (with "x" or
        # "x-oauth-basic" for a password): it is the credential.
        user = _mask("url_user")
    return f"{m.group('scheme')}://{user}:{_mask('url_password')}@"


def _repl_keyed(kind: str) -> Callable[[re.Match[str]], str]:
    """Keep the key and separator; mask the value, keeping its quotes."""

    def _fn(m: re.Match[str]) -> str:
        val = m.group("val")
        quote = ""
        for q in ('\\"', "\\'", '"', "'"):
            if val.startswith(q) and val.endswith(q) and len(val) >= 2 * len(q):
                quote = q
                break
        return f"{m.group('key')}{m.group('sep')}{quote}{_mask(kind)}{quote}"

    return _fn


# A quoted value: an escaped-quote string (JSON inside a JSON string) or a
# plainly quoted one.
_QUOTED_VALUE = (
    r'\\"(?:(?!\\").)*\\"'
    r"|\\'(?:(?!\\').)*\\'"
    r'|"(?:\\.|[^"\\\r\n])*"'
    r"|'(?:\\.|[^'\\\r\n])*'"
)
# After a quoted key: a quoted string, a list, or a bare token (number, null, word).
# A list ends at its bracket or, cut short, at the end of its line — so the
# branch always matches what it has read. Made to find the bracket, it read to
# the end of the line and gave up, once for every key on the line: a megabyte
# of `"token":[` took minutes.
_VALUE = rf"(?P<val>{_QUOTED_VALUE}|\[[^\]\r\n]*\]?|[^\s\"',;&{{}}\[\]\\]+)"

_SECRET_WORDS = (
    r"password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|"  # noqa: S105
    r"client[_-]?secret|private[_-]?key|token|credentials?"
)
# "sess" and "sid" only where a name starts (connect.sid, sess_id) — not inside
# "inside" or "assess". PHPSESSID and JSESSIONID are caught by the longer forms.
_SESSION_WORDS = r"session[_-]?id|sessid|session|(?<![A-Za-z])sess|(?<![A-Za-z])sid|remember[_-]?me"
# Short names that are a credential only when they are the whole name: a form
# field called "pass" (Drupal's), a query parameter called "key", "auth" or
# "sig". Inside a longer word ("passenger", "author", "monkey") they are not.
_EXACT_SECRET_NAMES = r"pass|auth|sig|signature"  # noqa: S105  (names, not values)
# "key" names a credential often (?key=AIza…) and something else as often
# ({"key": "color"}): only with a value long enough to be one.
_EXACT_KEY_NAMES = r"key"


def _quoted_key(words: str) -> re.Pattern[str]:
    """``"<key containing a word>": <value>`` — JSON, a Python/Ruby dict, YAML
    with quoted keys. The key may itself be escaped (``\\"password\\":``)."""
    return re.compile(
        rf"""(?P<key>\\?["'][\w.\- ]{{0,60}}?(?:{words})[\w.\- ]{{0,60}}?\\?["'])"""
        rf"(?P<sep>\s*(?::|=>|=)\s*)" + _VALUE,
        re.IGNORECASE,
    )


def _catalogue_rules() -> list[Rule]:
    """One rule for each kind of credential the catalogue tells by its shape,
    made from the catalogue's own pattern. Aggressive, as everything here: a
    sample key and the tail of a longer word are masked too.

    Credentials in a URL are not among them: the URL rule below masks the
    password and keeps the scheme, the user and the host readable."""
    rules: list[Rule] = []
    for p in secret_patterns.SECRET_PATTERNS:
        if p.kind == "url_credentials":
            continue
        rules.append(
            Rule(
                f"catalogue_{p.kind}",
                p.kind,
                # The catalogue's patterns are written for bytes; they hold
                # nothing but ASCII, and mean the same on text with re.ASCII.
                re.compile(p.regex.pattern.decode("ascii"), re.ASCII),
                _mask(p.kind),
                tuple(a.decode("ascii") for a in p.anchors),
            )
        )
    return rules


_PEM_KEY_HEADER = (
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
)
# What separates the lines of a key: a line break, as written or as escaped in
# a string, and the quotes, spaces and plus signs of a string cut into pieces.
_PEM_GAP = r"""(?:\\r|\\n|[\r\n \t"'+])"""

_RULES: list[Rule] = [
    # PEM private key blocks (multiline; a key is a few KB at most). The body
    # may not run into another BEGIN line, so a page of unterminated headers
    # costs one short scan each rather than a long one.
    Rule(
        "private_key",
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"(?:(?!-----BEGIN )[\s\S]){0,16000}?"
            r"-----END (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----"
        ),
        _mask("private_key"),
    ),
    # The same with no END line after it — a key cut short by a size limit, or
    # one whose end is somewhere else in the file. Masked from its BEGIN line
    # through the lines of key that follow; a BEGIN line with no key after it
    # (how parsing code names the format) is left alone.
    Rule(
        "private_key_open",
        "private_key",
        re.compile(
            _PEM_KEY_HEADER
            + _PEM_GAP
            + r"{0,12}(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset): [^\r\n\\]{0,160}"
            + _PEM_GAP
            + r"{1,8}){0,4}(?:[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/=]+\Z)"
            + r"(?:[A-Za-z0-9+/=]+|"
            + _PEM_GAP
            + r")*"
        ),
        _mask("private_key"),
        ("PRIVATE KEY",),
    ),
    # Authorization / Proxy-Authorization / Cookie header lines — keep the header
    # name, drop the rest of the line.
    Rule(
        "auth_header",
        "auth_header",
        re.compile(r"(?P<name>(?:Proxy-)?Authorization):[ \t]*[^\r\n]+", re.IGNORECASE),
        _repl_header("auth_header"),
    ),
    Rule(
        "set_cookie",
        "cookie",
        re.compile(r"(?P<name>Set-Cookie):[ \t]*(?P<rest>[^\r\n]+)", re.IGNORECASE),
        _repl_set_cookie,
    ),
    Rule(
        "cookie",
        "cookie",
        re.compile(r"(?<![A-Za-z-])(?P<name>Cookie):[ \t]*[^\r\n]+", re.IGNORECASE),
        _repl_header("cookie"),
    ),
    # Quoted keys: "Authorization": "Basic …", "Cookie": "…", "sessionId": "…",
    # {"password": "…"}. The header-line rules above need the colon straight
    # after the name, which a closing quote prevents.
    Rule(
        "quoted_auth",
        "auth_header",
        _quoted_key("authorization|x-api-key|x-auth"),
        _repl_keyed("auth_header"),
    ),
    Rule("quoted_cookie", "cookie", _quoted_key("cookie"), _repl_keyed("cookie")),
    Rule("quoted_secret", "secret", _quoted_key(_SECRET_WORDS), _repl_keyed("secret")),
    Rule("quoted_session", "session", _quoted_key(_SESSION_WORDS), _repl_keyed("session")),
    # Bearer / Basic credentials anywhere (outside a header line).
    Rule(
        "bearer_token",
        "bearer_token",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/\-]{8,}=*"),
        _mask("bearer_token"),
    ),
    Rule(
        "basic_auth",
        "basic_auth",
        re.compile(r"\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}"),
        _mask("basic_auth"),
    ),
    # JWTs — whole (header.payload.signature) or cut short by a size limit.
    Rule(
        "jwt",
        "jwt",
        re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}(?:\.[A-Za-z0-9_\-]+){0,2}"),
        _mask("jwt"),
    ),
    # Well-known provider token shapes.
    Rule(
        "aws_access_key",
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        _mask("aws_access_key"),
    ),
    Rule(
        "github_token",
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        _mask("github_token"),
    ),
    Rule(
        "slack_token",
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        _mask("slack_token"),
    ),
    Rule(
        "google_api_key",
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        _mask("google_api_key"),
    ),
    Rule(
        "stripe_key",
        "stripe_key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        _mask("stripe_key"),
    ),
    # Credentials embedded in a URL / connection string.
    Rule(
        "url_password",
        "url_password",
        re.compile(
            r"(?<![a-zA-Z0-9+.\-])(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]{0,30})://"
            # The user may be empty: redis://:password@host, https://:token@host.
            r"(?P<user>[^:/@\s]{0,200}):[^@/\s]{1,500}@"
        ),
        _repl_url_creds,
    ),
    # key = value / key: "value" assignments with a bare key.
    Rule(
        "secret",
        "secret",
        re.compile(
            rf"(?P<key>(?:{_SECRET_WORDS})[\w\-]{{0,40}}?)(?P<sep>\s*[:=]\s*)"
            rf"(?P<val>{_QUOTED_VALUE}|[^\s'\"]{{4,}})",
            re.IGNORECASE,
        ),
        _repl_keyed("secret"),
    ),
    # The same, where the whole name is a short credential word: "pass" as a
    # form field or JSON key, "?key=…", "&sig=…", "?auth=…".
    Rule(
        "exact_secret",
        "secret",
        re.compile(
            rf"""(?P<key>(?<![A-Za-z0-9_\-])\\?["']?(?:{_EXACT_SECRET_NAMES})\\?["']?)"""
            rf"(?P<sep>\s*[:=]\s*)"
            rf"(?P<val>\[REDACTED:[a-z_]{{1,40}}\]|{_QUOTED_VALUE}|[^\s'\"&;,}}\]]{{4,}})",
            re.IGNORECASE,
        ),
        _repl_keyed("secret"),
    ),
    Rule(
        "exact_key",
        "secret",
        re.compile(
            rf"""(?P<key>(?<![A-Za-z0-9_\-])\\?["']?(?:{_EXACT_KEY_NAMES})\\?["']?)"""
            r"(?P<sep>\s*[:=]\s*)"
            # (A value an earlier rule masked is matched whole, and so left alone.)
            r"""(?P<val>\[REDACTED:[a-z_]{1,40}\]|"[^"\r\n]{12,}"|'[^'\r\n]{12,}'"""
            r"""|[^\s'"&;,}\]]{12,})""",
            re.IGNORECASE,
        ),
        _repl_keyed("secret"),
    ),
    # A header whose name says it carries a key or token, whatever comes before:
    # Ocp-Apim-Subscription-Key, X-Functions-Key, X-Vault-Token, X-Amz-Security-Token.
    Rule(
        "key_header",
        "secret",
        re.compile(
            r"(?P<name>(?<![A-Za-z0-9-])[A-Za-z][A-Za-z0-9-]{0,60}-(?:Key|Token|Secret|Signature)):"
            r"[ \t]*[^\r\n]+",
            re.IGNORECASE,
        ),
        _repl_header("secret"),
    ),
    # A user and password given to a command: curl -u admin:S3cret, --user a:b.
    Rule(
        "command_credentials",
        "secret",
        re.compile(
            r"(?P<key>(?<![\w-])(?:-u|--user|--proxy-user))(?P<sep>[ \t=]+)"
            r"(?P<val>'[^'\r\n]{1,300}'|\"[^\"\r\n]{1,300}\"|[^\s:'\"]{1,200}:[^\s'\"]{1,300})"
        ),
        _repl_keyed("secret"),
    ),
    # Tokens recognisable by their own prefix: OpenAI and Anthropic keys,
    # GitLab and fine-grained GitHub tokens, npm, PyPI, Hugging Face.
    Rule(
        "vendor_token",
        "secret",
        re.compile(
            r"(?<![A-Za-z0-9_\-])(?:sk-(?:proj-|ant-|live-|svcacct-)?[A-Za-z0-9_\-]{20,}"
            r"|glpat-[A-Za-z0-9_\-]{20,}|github_pat_[A-Za-z0-9_]{22,}"
            r"|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_\-]{40,}|hf_[A-Za-z0-9]{30,})"
        ),
        _mask("secret"),
    ),
    # Every other credential the catalogue knows by its shape. After the rules
    # above, so that what they mask keeps the name it has always had.
    *_catalogue_rules(),
    # Session identifiers as key=value (a cookie pair, a query parameter):
    # PHPSESSID=…, JSESSIONID=…, connect.sid=…, session=…
    Rule(
        "session",
        "session",
        re.compile(
            rf"(?P<key>(?:{_SESSION_WORDS})[\w\-]{{0,20}}?)(?P<sep>=)"
            rf"(?P<val>{_QUOTED_VALUE}|[^\s'\";&,]{{4,}})",
            re.IGNORECASE,
        ),
        _repl_keyed("session"),
    ),
    # PII: email addresses.
    Rule(
        "email",
        "email",
        re.compile(
            r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,}\b"
        ),
        _mask("email"),
    ),
    # Payment cards. "pan" is the card-shaped 4-4-4-4 form; "card_number" is any
    # 13–16 digit run, which also catches timestamps — callers pick one.
    Rule(
        "pan",
        "card_number",
        re.compile(r"\b(?:[0-9]{4}[ \-]?){3}[0-9]{4}\b"),
        _mask("card_number"),
    ),
    Rule(
        "card_number",
        "card_number",
        re.compile(r"\b(?:\d[ -]?){13,16}\b"),
        _mask("card_number"),
    ),
    # Long high-entropy hex / base64 blobs that slipped past the specific rules.
    Rule(
        "high_entropy",
        "high_entropy",
        re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}"),
        _mask("high_entropy"),
    ),
]

_PII_RULES = frozenset({"email"})

# What goes to a model: everything, with the broad card rule.
MODEL_SKIP: frozenset[str] = frozenset({"pan"})
# What is stored as evidence: keep hashes, ETags and timestamps readable — the
# card-shaped rule only, and no blanket high-entropy rule.
EVIDENCE_SKIP: frozenset[str] = frozenset({"card_number", "high_entropy"})


_PLACEHOLDER = r"\[REDACTED:[a-z_]{1,40}\]"
_ONLY_PLACEHOLDER = re.compile(rf"""\\?["']?{_PLACEHOLDER}\\?["']?""")
_HEADER_ALREADY = re.compile(rf"[A-Za-z0-9-]+:[ \t]*{_PLACEHOLDER}\s*")


def _already_masked(m: re.Match[str]) -> bool:
    """Whether what this match would mask is already a placeholder: its value
    (rules that name one), or all of it after a header's name."""
    val = m.groupdict().get("val")
    if val is not None:
        return _ONLY_PLACEHOLDER.fullmatch(val) is not None
    whole = m.group(0)
    return (
        _ONLY_PLACEHOLDER.fullmatch(whole) is not None
        or _HEADER_ALREADY.fullmatch(whole) is not None
    )


def redact(
    text: str | None, *, redact_pii: bool = True, skip: frozenset[str] = MODEL_SKIP
) -> RedactionResult:
    """Return the text with secrets (and, by default, PII) masked, plus by-kind counts."""
    if not text:
        return RedactionResult(text or "", {})

    counts: Counter[str] = Counter()
    out = text
    for rule in _RULES:
        if rule.name in skip or (rule.name in _PII_RULES and not redact_pii):
            continue
        if rule.anchors and not any(a in out for a in rule.anchors):
            continue

        def _counting_repl(m: re.Match[str], _rule: Rule = rule) -> str:
            # Don't re-redact (and double-count) what an earlier rule masked —
            # which is when the secret part of this match is a placeholder and
            # nothing else. A match that merely contains one is still masked:
            # skipped whole, "Cookie: auth=…; note=[REDACTED:x]" kept its
            # cookie, and a response had only to say "[REDACTED:" to switch a
            # rule off for itself.
            if _already_masked(m):
                return m.group(0)
            new = _rule.repl(m) if callable(_rule.repl) else _rule.repl
            if new != m.group(0):
                counts[_rule.kind] += 1
            return new

        out = rule.pattern.sub(_counting_repl, out)

    return RedactionResult(out, dict(counts))


def redact_mapping(
    values: dict[str, str | None], *, redact_pii: bool = True
) -> tuple[dict[str, str], dict[str, int]]:
    """Redact each value in a mapping, merging the by-kind counts."""
    cleaned: dict[str, str] = {}
    total: Counter[str] = Counter()
    for key, value in values.items():
        r = redact(value, redact_pii=redact_pii)
        cleaned[key] = r.text
        total.update(r.hits)
    return cleaned, dict(total)
