"""What of an IPA a reviewer — a person or a model — is given to read.

An Android app is decompiled and its code is reviewed (app/apk/decompile.py).
Nothing here decompiles an iOS app. What the analysis did read of it is text
all the same, and says a good deal: the property lists the app ships, the
entitlements in its signature, and the strings of its executable — the
addresses it holds, the messages it formats, and the names of the system
functions and Objective-C methods it calls.

The excerpts have the shape of the decompiler's, so the review agent
(app/ai/agents/apk_review.py) reads both: a path, and numbered lines. They are
masked when they are made, as those are. A string of an executable is not a
line of code: it says that a name is in the program, not where it is used or
how. The agent is told so, and what it proposes from one says so.
"""

from __future__ import annotations

import plistlib
import re
from typing import Any

from app.ai.redaction import redact
from app.config import get_settings

# Property lists and other configuration shipped beside the executable.
MAX_CONFIG_FILES = 12
MAX_CONFIG_BYTES = 256 * 1024
MIN_STRING = 6
MAX_STRING = 300
# Of the executable, searched for strings: the first slice's worth.
MAX_STRINGS_BYTES = 64 * 1024 * 1024
MAX_PER_TOPIC = 400

_PRINTABLE = re.compile(rb"[\x20-\x7e]{%d,%d}" % (MIN_STRING, MAX_STRING))
_CONFIG = re.compile(r"^[^/]+\.(?:plist|json|xcconfig|xml|ya?ml|properties|conf|cfg|ini)$", re.I)

# What a string of the executable is about, by what it matches. The first
# topic that matches takes the string.
TOPICS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "network and TLS",
        re.compile(
            r"(?i)https?://|wss?://|certificate|sslpinning|pinnedcert|SecTrust|"
            r"AuthenticationChallenge|validatesDomainName|allowsAnyHTTPS|NSURLCredential|"
            r"kCFStreamSSL|TLSMinimum|trustAll|serverTrust"
        ),
    ),
    (
        "cryptography and randomness",
        re.compile(
            r"\bCC_(?:MD[245]|SHA1)\b|_CC_(?:MD[245]|SHA1)|CCCrypt|CCHmac|CCKeyDerivation|"
            r"SecKey|SecRandom|^_?(?:rand|srand|random|srandom|drand48)$|"
            r"(?i:\b(?:aes|des|rc4|ecb|md5|sha1|hmac|pbkdf)\b)"
        ),
    ),
    (
        "keychain and storage",
        re.compile(
            r"kSecAttr|kSecClass|SecItem|NSFileProtection|NSUserDefaults|sqlite3_|"
            r"(?i:\b(?:select|insert|update|delete)\b.{0,80}(?:%@|%s|%d|\?))|"
            r"UIPasteboard|generalPasteboard|writeToFile|NSTemporaryDirectory|"
            r"archivedData|unarchive"
        ),
    ),
    (
        "web views and links",
        re.compile(
            r"UIWebView|WKWebView|evaluateJavaScript|addScriptMessageHandler|"
            r"loadHTMLString|allow(?:File|Universal)AccessFromFileURLs|javaScriptEnabled|"
            r"openURL|canOpenURL|continueUserActivity"
        ),
    ),
    (
        "commands and code loading",
        re.compile(
            r"^_?(?:system|popen|fork|execv[pe]?|posix_spawnp?|dlopen|dlsym|ptrace|sysctl)$|"
            r"^_?(?:gets|strcpy|strcat|sprintf|vsprintf)$|NSTask|"
            r"/Applications/Cydia|/bin/(?:ba)?sh|MobileSubstrate|/private/var/lib/apt"
        ),
    ),
    (
        "credentials and logging",
        re.compile(
            r"(?i)passw(?:or)?d|passcode|secret|api[_-]?key|access[_-]?token|auth[_-]?token|"
            r"bearer|authorization|private[_-]?key|NSLog|os_log"
        ),
    ),
)


def _numbered(lines: list[str], budget: int) -> tuple[str, bool]:
    """``lines`` as the decompiler writes an excerpt: "   12: text"."""
    out: list[str] = []
    size = 0
    for n, line in enumerate(lines, 1):
        row = f"{n:>5}: {line[:400]}"
        if size + len(row) + 1 > budget:
            return "\n".join(out), True
        out.append(row)
        size += len(row) + 1
    return "\n".join(out), False


def strings_of(data: bytes) -> dict[str, list[str]]:
    """The strings of an executable that are about something a review looks
    at, by topic, each once and in the order the file holds them."""
    by_topic: dict[str, list[str]] = {name: [] for name, _ in TOPICS}
    seen: set[str] = set()
    for m in _PRINTABLE.finditer(data[:MAX_STRINGS_BYTES]):
        text = m.group().decode("ascii").strip()
        if len(text) < MIN_STRING - 1 or text in seen:
            continue
        for name, pattern in TOPICS:
            if pattern.search(text):
                if len(by_topic[name]) < MAX_PER_TOPIC:
                    by_topic[name].append(text)
                    seen.add(text)
                break
    return by_topic


def _as_text(data: bytes) -> str:
    """A configuration file as the text it says: a binary property list as
    its XML, anything else as it is."""
    if data[:6] == b"bplist":
        try:
            data = plistlib.dumps(plistlib.loads(data), fmt=plistlib.FMT_XML)
        except Exception:  # noqa: BLE001 — hostile input; unreadable is not text
            return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def _plist_text(value: dict[str, Any]) -> str:
    try:
        return plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=True).decode("utf-8")
    except Exception:  # noqa: BLE001 — a value plistlib cannot write
        return ""


def build(
    *,
    info: dict[str, Any],
    entitlements: dict[str, Any],
    executable: str,
    binary: bytes,
    configs: list[tuple[str, bytes]],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """The excerpts of one app, and what went into them. ``binary`` is empty
    for an executable that could not be read (an encrypted one)."""
    settings = get_settings()
    budget = settings.apk_review_file_chars
    out: list[dict[str, Any]] = []
    masked = 0

    def add(path: str, kind: str, lines: list[str], why: str) -> None:
        nonlocal masked
        if not lines or len(out) >= settings.apk_review_max_files:
            return
        body, cut = _numbered(lines, budget)
        clean = redact(body, redact_pii=settings.ai_redact_pii)
        masked += sum(clean.hits.values())
        out.append(
            {
                "path": path,
                "tool": kind,
                "why": [why],
                "score": 0,
                "partial": cut,
                "text": clean.text,
            }
        )

    add("Info.plist", "plist", _plist_text(info).splitlines(), "what the app declares")
    if entitlements:
        add(
            f"{executable or 'app'}.entitlements",
            "plist",
            _plist_text(entitlements).splitlines(),
            "what the signature entitles the app to",
        )
    strings = strings_of(binary) if binary else {}
    for topic, lines in strings.items():
        add(f"strings/{executable or 'app'} ({topic})", "strings", lines, topic)
    shown = 0
    for name, data in configs:
        if shown >= MAX_CONFIG_FILES:
            break
        if name == "Info.plist" or not _CONFIG.match(name) or len(data) > MAX_CONFIG_BYTES:
            continue
        text = _as_text(data)
        if text.strip():
            add(name, "config", text.splitlines(), "configuration")
            shown += 1
    return out, {
        "excerpts": len(out),
        "strings": sum(len(v) for v in strings.values()),
        "secrets_masked": masked,
    }
