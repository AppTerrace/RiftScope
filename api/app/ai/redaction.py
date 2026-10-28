"""Redaction — strip secrets and PII from evidence BEFORE any model call.

This runs regardless of provider (self-hosted, hosted, or the built-in proposer):
nothing sensitive should ever leave the deterministic core, and a hosted model is
an external service. Redaction is deliberately aggressive — a false positive costs
a model a little context; a false negative leaks a credential.

Each match is replaced with a typed placeholder like ``[REDACTED:bearer_token]`` so
the model still sees the *shape* of the evidence, and the audit record keeps a
by-kind count (never the raw values) for after-the-fact transparency.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass
class RedactionResult:
    text: str
    hits: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.hits.values())


def _mask(kind: str) -> str:
    return f"[REDACTED:{kind}]"


# Rules that need to preserve part of the match (a header name, a URL scheme) use a
# replacement function; the rest are straight substitutions. Order matters — the
# most specific / highest-entropy patterns run first so a broad rule can't shadow a
# precise one.


def _repl_header(kind: str):
    def _fn(m: re.Match[str]) -> str:
        return f"{m.group('name')}: {_mask(kind)}"

    return _fn


def _repl_url_creds(m: re.Match[str]) -> str:
    return f"{m.group('scheme')}://{m.group('user')}:{_mask('url_password')}@"


def _repl_assignment(m: re.Match[str]) -> str:
    return f"{m.group('key')}{m.group('sep')}{_mask('secret')}"


_Repl = str | Callable[[re.Match[str]], str]

_RULES: list[tuple[str, re.Pattern[str], _Repl]] = [
    # PEM private key blocks (multiline).
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----.*?"
            r"-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
            re.DOTALL,
        ),
        _mask("private_key"),
    ),
    # Authorization / Proxy-Authorization / Cookie headers — keep the header name.
    (
        "auth_header",
        re.compile(r"(?P<name>(?:Proxy-)?Authorization):\s*[^\r\n]+", re.IGNORECASE),
        _repl_header("auth_header"),
    ),
    (
        "cookie",
        re.compile(r"(?P<name>(?:Set-)?Cookie):\s*[^\r\n]+", re.IGNORECASE),
        _repl_header("cookie"),
    ),
    # Bearer tokens anywhere (outside a header line).
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{8,}"), _mask("bearer_token")),
    # JWTs (header.payload.signature).
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
        _mask("jwt"),
    ),
    # Well-known provider token shapes.
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), _mask("aws_access_key")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), _mask("github_token")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), _mask("slack_token")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), _mask("google_api_key")),
    (
        "stripe_key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        _mask("stripe_key"),
    ),
    # Credentials embedded in a URL / connection string.
    (
        "url_password",
        re.compile(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*)://(?P<user>[^:/@\s]+):[^@/\s]+@"),
        _repl_url_creds,
    ),
    # key = value / key: "value" style secret assignments.
    (
        "secret",
        re.compile(
            r"(?P<key>(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|"
            r"client[_-]?secret|token|private[_-]?key)\s*)(?P<sep>[:=]\s*)"
            r"['\"]?[^\s'\"]{4,}['\"]?",
            re.IGNORECASE,
        ),
        _repl_assignment,
    ),
    # PII: email addresses.
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        _mask("email"),
    ),
    # Payment-card-like digit runs (13–16 digits, optional separators).
    (
        "card_number",
        re.compile(r"\b(?:\d[ -]?){13,16}\b"),
        _mask("card_number"),
    ),
    # Long high-entropy hex / base64 blobs that slipped past the specific rules.
    (
        "high_entropy",
        re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
        _mask("high_entropy"),
    ),
]

_EMAIL_KINDS = {"email"}


def redact(text: str | None, *, redact_pii: bool = True) -> RedactionResult:
    """Return the text with secrets (and, by default, PII) masked, plus by-kind counts."""
    if not text:
        return RedactionResult(text or "", {})

    counts: Counter[str] = Counter()
    out = text
    for kind, pattern, repl in _RULES:
        if kind in _EMAIL_KINDS and not redact_pii:
            continue

        def _counting_repl(m: re.Match[str], _kind: str = kind, _repl: _Repl = repl) -> str:
            # Don't re-redact (and double-count) a placeholder an earlier rule inserted.
            if "[REDACTED:" in m.group(0):
                return m.group(0)
            counts[_kind] += 1
            return _repl(m) if callable(_repl) else _repl

        out = pattern.sub(_counting_repl, out)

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
