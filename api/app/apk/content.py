"""One pass over what an APK ships: its code, resource strings, assets and
native libraries.

Each file is read once and handed to every scanner that cares, so a large app
costs one inflation per file:

  - byte patterns for credentials, URLs and cipher names, run on the raw bytes
    (a string in a DEX or a shared library is its bytes, so nothing needs
    decoding first);
  - for DEX files, the structural questions: which platform methods the code
    refers to, and whether its TLS callbacks are stubs.

A file a limit refused is recorded in ``Corpus.skipped``; the checks that
depend on it then report themselves as incomplete instead of clean.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Callable
from dataclasses import dataclass, field

from app.apk.arsc import ResourceTable
from app.apk.components import Libraries
from app.apk.container import MB, ApkArchive, Incomplete
from app.apk.dex import ClassDef, DexError, DexFile, pretty

_DEX_NAME = re.compile(r"^classes\d*\.dex$")
# Media and fonts: large, and never where a credential is kept.
_SKIP_EXT = frozenset(
    {
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "bmp",
        "ico",
        "svg",
        "mp3",
        "mp4",
        "m4a",
        "aac",
        "ogg",
        "wav",
        "webm",
        "mkv",
        "avi",
        "mov",
        "flac",
        "opus",
        "ttf",
        "otf",
        "woff",
        "woff2",
        "eot",
        "ttc",
        "zip",
        "gz",
        "br",
        "zst",
        "lottie",
        "pdf",
        "tflite",
        "onnx",
    }
)
_TEXT_EXT = frozenset(
    {
        "json",
        "xml",
        "properties",
        "js",
        "mjs",
        "html",
        "htm",
        "txt",
        "yml",
        "yaml",
        "cfg",
        "conf",
        "ini",
        "env",
        "pem",
        "key",
        "crt",
        "cer",
        "plist",
        "toml",
        "config",
        "bundle",
    }
)
_KEYSTORE_EXT = frozenset(
    {
        "jks",
        "keystore",
        "bks",
        "p12",
        "pfx",
    }
)
_ABI_ORDER = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
MAX_ASSET_BYTES = 48 * MB
MAX_FILES = 6_000
MAX_HITS_PER_KIND = 40
MAX_HOSTS = 400
MAX_CLASSES_LISTED = 40


_UPPER_DIGIT = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_ALNUM = _UPPER_DIGIT + b"abcdefghijklmnopqrstuvwxyz"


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


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        "private_key",
        (b"PRIVATE KEY-----",),
        # A key body must follow: the bare header is how parsing code names it.
        re.compile(
            rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
            rb"(?:\\r|\\n|[\r\n \t]){0,8}[A-Za-z0-9+/]{40,}"
        ),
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
        "slack_token", (b"xox",), re.compile(rb"xox[baprs]-[0-9]{8,}-[0-9A-Za-z\-]{10,80}")
    ),
    SecretPattern(
        "slack_webhook",
        (b"hooks.slack.com/services/",),
        re.compile(
            rb"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}"
        ),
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
        "sendgrid_key",
        (b"SG.",),
        re.compile(rb"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
        _ALNUM,
    ),
    SecretPattern(
        "url_credentials",
        (b"://",),
        re.compile(
            rb"https?://[A-Za-z0-9._%+\-]{1,64}:[^@\s/\"'<>\x00-\x1f]{1,64}@"
            # A name with a TLD, an IPv4 address, or a bare name on an
            # internal network.
            rb"(?:[A-Za-z0-9.\-]{1,200}\.[A-Za-z]{2,24}|\d{1,3}(?:\.\d{1,3}){3}"
            rb"|[A-Za-z0-9][A-Za-z0-9\-]{1,62})(?![A-Za-z0-9\-])"
        ),
    ),
)
# Documentation samples that ship inside SDKs.
_PLACEHOLDERS = (b"EXAMPLE", b"example")
# For a credential in a URL the sample is the user and password, or the host:
# a real password for db.myexampleshop.com is not a sample.
_PLACEHOLDER_USERINFO = frozenset(
    {
        b"user:pass",
        b"user:password",
        b"username:password",
        b"user:passwd",
        b"username:pass",
        b"login:password",
        b"name:password",
        b"foo:bar",
    }
)
_PLACEHOLDER_HOSTS = (b"example.com", b"example.org", b"example.net", b"example", b"localhost")

# The host of a URL, after any user:password@ in front of it.
_URL = re.compile(
    rb"(https?)://(?:[A-Za-z0-9._%+\-]{1,64}(?::[^@\s/\"'<>\x00-\x1f]{0,64})?@)?"
    rb"([A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?)(:\d{1,5})?"
)
# What follows the host in a URL: its path and query, as far as they go.
_URL_TAIL = re.compile(rb"/[A-Za-z0-9_\-./%{}~+=:@,$!*'()?&]{0,300}")
MAX_URLS = 4000
_FIREBASE = re.compile(
    rb"https://([a-z0-9\-]{3,60})(?:\.firebaseio\.com|\.[a-z0-9\-]+\.firebasedatabase\.app)"
)
# A whole DEX string that names a cipher: the byte before it is its length.
_CIPHER = re.compile(
    rb"((?:AES|DES|DESede|Blowfish|RC2|RC4|ARCFOUR)(?:/[A-Za-z0-9]{2,12}/[A-Za-z0-9]{3,24})?)\x00"
)

# Namespaces, DTDs, licences and documentation: an http:// that is never fetched.
_NOT_ENDPOINTS = (
    "schemas.android.com",
    "w3.org",
    "ns.adobe.com",
    "xmlpull.org",
    "xml.org",
    "apache.org",
    "java.sun.com",
    "purl.org",
    "xmlsoap.org",
    "schemas.microsoft.com",
    "openxmlformats.org",
    "json-schema.org",
    "relaxng.org",
    "saxproject.org",
    "unicode.org",
    "ietf.org",
    "oasis-open.org",
    "gnu.org",
    "opensource.org",
    "creativecommons.org",
    "mozilla.org",
    "example.com",
    "example.org",
    "example.net",
)
# The device itself, and the emulator's name for the machine it runs on.
_LOOPBACK = frozenset({"10.0.2.2", "0.0.0.0", "localhost"})  # noqa: S104 — compared, never bound
# A feature identifier such as http://javax.xml.transform.dom.DOMSource looks
# like a URL and is not one: a host must end in something a registry sells.
_GENERIC_TLDS = frozenset(
    {
        "com",
        "net",
        "org",
        "io",
        "dev",
        "app",
        "info",
        "biz",
        "edu",
        "gov",
        "mil",
        "int",
        "cloud",
        "xyz",
        "tech",
        "online",
        "site",
        "store",
        "shop",
        "live",
        "news",
        "media",
        "link",
        "click",
        "top",
        "club",
        "pro",
        "mobi",
        "name",
        "aero",
        "asia",
        "cat",
        "coop",
        "jobs",
        "museum",
        "tel",
        "travel",
        "page",
        "blog",
        "wiki",
        "world",
        "today",
        "life",
        "work",
        "zone",
        "space",
        "fun",
        "games",
        "digital",
        "network",
        "systems",
        "solutions",
        "services",
        "software",
        "finance",
        "bank",
        "money",
        "health",
        "care",
        "global",
        "group",
        "team",
        "agency",
        "company",
        "email",
        "support",
        "help",
        "tools",
        "codes",
        "run",
    }
)
# Names used inside an organisation's own network.
_PRIVATE_TLDS = frozenset({"local", "internal", "intranet", "lan", "corp", "home", "test"})
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
# Licence and documentation files shipped next to the code.
_PROSE_FILE = re.compile(
    r"(?i)(licen[sc]e|notice|readme|changelog|copying|authors|third[-_]?party)"
)

_TLS_METHODS = frozenset({"checkServerTrusted", "verify", "onReceivedSslError", "proceed"})
_API_METHODS = frozenset(
    {
        "addJavascriptInterface",
        "setAllowUniversalAccessFromFileURLs",
        "setAllowFileAccessFromFileURLs",
        "getInstance",
    }
)
_HOSTNAME_VERIFIER = "Ljavax/net/ssl/HostnameVerifier;"
_ALLOW_ALL_TYPES = frozenset(
    {
        "Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;",
        "Lorg/apache/http/conn/ssl/NoopHostnameVerifier;",
    }
)
_APACHE_SSL_FACTORY = frozenset({"Lorg/apache/http/conn/ssl/SSLSocketFactory;"})


@dataclass
class SecretHit:
    source: str  # the file it was found in
    masked: str


@dataclass
class Corpus:
    """What the pass found, and what it could not look at."""

    # Host names of the backends the app belongs to (none = unknown).
    target_hosts: tuple[str, ...] = ()
    dex_files: list[str] = field(default_factory=list)
    files_scanned: int = 0
    # Files a limit kept out of the pass, as "why" sentences, split by what
    # they would have been scanned for.
    skipped_code: list[str] = field(default_factory=list)
    skipped_content: list[str] = field(default_factory=list)

    secrets: dict[str, list[SecretHit]] = field(default_factory=dict)
    secret_totals: dict[str, int] = field(default_factory=dict)
    keystore_files: list[str] = field(default_factory=list)

    http_hosts: dict[str, str] = field(default_factory=dict)  # host -> file it is in
    # Every URL with its path, as written: url -> file (app/apk/endpoints.py).
    urls: dict[str, str] = field(default_factory=dict)
    https_hosts: set[str] = field(default_factory=set)
    firebase_databases: dict[str, str] = field(default_factory=dict)  # url -> file

    # Code findings: class names (dotted), per question.
    trust_all_classes: list[str] = field(default_factory=list)
    hostname_all_classes: list[str] = field(default_factory=list)
    allow_all_references: list[str] = field(default_factory=list)
    ssl_proceed_classes: list[str] = field(default_factory=list)
    js_interface_receivers: list[str] = field(default_factory=list)
    file_access_methods: list[str] = field(default_factory=list)
    weak_ciphers: dict[str, str] = field(default_factory=dict)  # transformation -> dex file
    native_abis: list[str] = field(default_factory=list)
    # Third-party libraries and their versions, by the markers builds leave.
    libraries: Libraries = field(default_factory=Libraries)


def _mask(value: bytes) -> str:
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


def _is_sample(kind: str, value: bytes) -> bool:
    """A documentation sample, not a credential of this app's."""
    if kind != "url_credentials":
        return any(p in value for p in _PLACEHOLDERS)
    head, _, host = value.rpartition(b"@")
    userinfo = head.partition(b"://")[2].lower()
    host = host.lower()
    user, _, password = userinfo.partition(b":")
    if len(password) < 3 and len(user) < 16:
        # "a:b@c" is a format, not a login. A long user with a one-letter
        # password is an API key sent as the user name, and is one.
        return True
    return userinfo in _PLACEHOLDER_USERINFO or any(
        host == h or host.endswith(b"." + h) for h in _PLACEHOLDER_HOSTS
    )


def _word_before(data: bytes, start: int, end: int, not_after: bytes) -> bool:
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


def _add_unique(items: list[str], value: str, limit: int = MAX_CLASSES_LISTED) -> None:
    if value and value not in items and len(items) < limit:
        items.append(value)


def _scan_secrets(corpus: Corpus, source: str, data: bytes) -> None:
    for pattern in SECRET_PATTERNS:
        if not any(a in data for a in pattern.anchors):
            continue
        hits = corpus.secrets.setdefault(pattern.kind, [])
        # Per file: the same header line in three files is three key files.
        seen = {(h.masked, h.source) for h in hits}
        for m in pattern.regex.finditer(data):
            value = m.group(0)
            if pattern.not_after and _word_before(data, m.start(), m.end(), pattern.not_after):
                continue
            if _is_sample(pattern.kind, value):
                continue
            corpus.secret_totals[pattern.kind] = corpus.secret_totals.get(pattern.kind, 0) + 1
            masked = _mask(value)
            if (masked, source) not in seen and len(hits) < MAX_HITS_PER_KIND:
                seen.add((masked, source))
                hits.append(SecretHit(source, masked))
        if not hits:
            del corpus.secrets[pattern.kind]


def _is_endpoint(host: str, target_hosts: tuple[str, ...] = ()) -> bool:
    if any(host == t or host.endswith("." + t) for t in target_hosts):
        return True  # a target's own name or address, whatever it looks like
    if "." not in host or host in _LOOPBACK or host.startswith("127."):
        return False
    if _IPV4.match(host):
        return True
    tld = host.rsplit(".", 1)[-1]
    if not (tld in _GENERIC_TLDS or tld in _PRIVATE_TLDS or (len(tld) == 2 and tld.isalpha())):
        return False
    return not any(host == n or host.endswith("." + n) for n in _NOT_ENDPOINTS)


def _carries_secret(url: bytes) -> bool:
    """Is part of this URL itself a credential — a Slack webhook, say, whose
    path is the secret? Such a URL is listed by its host only."""
    return any(
        p.kind != "url_credentials" and any(a in url for a in p.anchors) and p.regex.search(url)
        for p in SECRET_PATTERNS
    )


def _scan_urls(corpus: Corpus, source: str, data: bytes) -> None:
    if b"://" not in data:
        return
    for m in _URL.finditer(data):
        host = m.group(2).decode("ascii", "replace").lower().rstrip(".")
        if not _is_endpoint(host, corpus.target_hosts):
            continue
        if len(corpus.urls) < MAX_URLS:
            # The host is what the checks below ask about; the path after it
            # is what a tester asks about. A user and password in front of
            # the host are neither, and are not kept.
            tail = _URL_TAIL.match(data, m.end())
            base = m.group(1) + b"://" + m.group(2) + (m.group(3) or b"")
            whole = base + (tail.group(0) if tail else b"")
            url = (base if _carries_secret(whole) else whole).decode("ascii", "replace")
            corpus.urls.setdefault(url, source)
        if m.group(1) == b"http":
            if host not in corpus.http_hosts and len(corpus.http_hosts) < MAX_HOSTS:
                corpus.http_hosts[host] = source
        elif len(corpus.https_hosts) < MAX_HOSTS:
            corpus.https_hosts.add(host)
    if b"firebase" in data:
        for m in _FIREBASE.finditer(data):
            url = m.group(0).decode("ascii", "replace")
            if len(corpus.firebase_databases) < 20:
                corpus.firebase_databases.setdefault(url, source)


def _returns_true(units: tuple[int, ...]) -> bool:
    """``const/4 vA, 1`` then ``return vA`` — the whole method."""
    return (
        len(units) == 2
        and units[0] & 0xFF == 0x12
        and units[0] >> 12 == 1
        and units[1] & 0xFF == 0x0F
    )


def _scan_dex(
    corpus: Corpus, name: str, data: bytes, check_deadline: Callable[[], None] = lambda: None
) -> list[str]:
    """Read one DEX file into ``corpus``. Returns why not all of it was read
    (empty when it was). ``check_deadline`` raises when the analysis has run
    out of time; it is asked between classes."""
    dex = DexFile(data)
    named = dex.methods_named(_TLS_METHODS | _API_METHODS)

    # Which of this file's own classes define the callbacks worth opening.
    defining: dict[str, set[int]] = {}
    for callback in ("checkServerTrusted", "verify", "onReceivedSslError"):
        for index, owner in named.get(callback, ()):
            defining.setdefault(owner, set()).add(index)
    proceed = {
        index
        for index, owner in named.get("proceed", ())
        if owner == "Landroid/webkit/SslErrorHandler;"
    }
    own: dict[str, ClassDef] = {}
    if defining:
        for n, cls in enumerate(dex.classes()):
            # Every class of the file is walked here, and a crafted one can make
            # each cost a great deal: the time limit is asked as it goes.
            if n % 256 == 0:
                check_deadline()
            if cls.name in defining:
                own[cls.name] = cls

    # A lambda compiles to a class whose verify() only forwards to a static
    # method; that method's body is the verifier.
    forwarded: dict[int, str] = {}

    for n, cls in enumerate(own.values()):
        if n % 64 == 0:
            check_deadline()
        for method in dex.methods(cls):
            if method.index not in defining[cls.name]:
                continue
            units = dex.code(method)
            if not units:
                continue
            if method.name == "checkServerTrusted" and len(units) == 1 and units[0] & 0xFF == 0x0E:
                _add_unique(corpus.trust_all_classes, pretty(cls.name))
            elif method.name == "verify" and _HOSTNAME_VERIFIER in cls.interfaces:
                if _returns_true(units):
                    _add_unique(corpus.hostname_all_classes, pretty(cls.name))
                elif (
                    len(units) == 5
                    and units[0] & 0xFF == 0x71  # invoke-static
                    and units[3] & 0xFF == 0x0A  # move-result
                    and units[4] & 0xFF == 0x0F  # return
                ):
                    forwarded[units[1]] = pretty(cls.name)
            elif method.name == "onReceivedSslError" and proceed:
                for i in range(len(units) - 1):
                    # invoke-virtual / invoke-virtual/range, then the method index
                    if units[i] & 0xFF in (0x6E, 0x74) and units[i + 1] in proceed:
                        _add_unique(corpus.ssl_proceed_classes, pretty(cls.name))
                        break

    if forwarded:
        targets: dict[str, set[int]] = {}
        for index, owner, _name in dex.method_refs():
            if index in forwarded:
                targets.setdefault(owner, set()).add(index)
        for n, cls in enumerate(dex.classes()):
            if n % 1024 == 0:
                check_deadline()
            wanted = targets.get(cls.name)
            if not wanted:
                continue
            for method in dex.methods(cls):
                if method.index in wanted and _returns_true(dex.code(method)):
                    _add_unique(corpus.hostname_all_classes, forwarded[method.index])

    for descriptor in dex.type_descriptors():
        if descriptor in _ALLOW_ALL_TYPES:
            _add_unique(corpus.allow_all_references, pretty(descriptor))
    for owner, field_name in dex.field_refs_of(_APACHE_SSL_FACTORY):
        if field_name == "ALLOW_ALL_HOSTNAME_VERIFIER":
            _add_unique(corpus.allow_all_references, f"{pretty(owner)}.{field_name}")

    for _index, owner in named.get("addJavascriptInterface", ()):
        _add_unique(corpus.js_interface_receivers, pretty(owner))
    for setting in ("setAllowUniversalAccessFromFileURLs", "setAllowFileAccessFromFileURLs"):
        if named.get(setting):
            _add_unique(corpus.file_access_methods, setting)

    uses_cipher = any(
        owner == "Ljavax/crypto/Cipher;" for _i, owner in named.get("getInstance", ())
    )
    if uses_cipher:
        for m in _CIPHER.finditer(data):
            text = m.group(1)
            # The length byte in front makes it a whole string, not a substring.
            if m.start() == 0 or data[m.start() - 1] != len(text):
                continue
            transformation = text.decode("ascii")
            if _is_weak_cipher(transformation) and len(corpus.weak_ciphers) < 30:
                corpus.weak_ciphers.setdefault(transformation, name)
    return list(dex.problems)


def _is_weak_cipher(transformation: str) -> bool:
    algorithm, _, rest = transformation.partition("/")
    if algorithm in ("DES", "RC2", "RC4", "ARCFOUR", "DESede"):
        return True
    return rest.upper().startswith("ECB/")


def _ext(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def _select(apk: ApkArchive, corpus: Corpus) -> tuple[list[str], list[str]]:
    """(DEX files, other files worth scanning), in a fixed order."""
    names = sorted(apk.names)
    dex = [n for n in names if _DEX_NAME.match(n)]
    limit = apk.limits.max_dex_files
    if len(dex) > limit:
        corpus.skipped_code.append(f"{len(dex) - limit} DEX file(s) beyond the first {limit}")
        dex = dex[:limit]

    abis = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") == 2})
    corpus.native_abis = abis
    abi = next((a for a in _ABI_ORDER if a in abis), abis[0] if abis else "")

    other: list[str] = []
    for n in names:
        ext = _ext(n)
        if ext in _KEYSTORE_EXT:
            _add_unique(corpus.keystore_files, n, 50)
        if n in dex or n == "AndroidManifest.xml" or n == "resources.arsc":
            continue
        if n.startswith("META-INF/") or ext in _SKIP_EXT:
            continue
        if (
            n.startswith(("assets/", "res/raw/"))
            or (abi and n.startswith(f"lib/{abi}/") and ext == "so")
            or ext in _TEXT_EXT
            and not n.startswith("res/")
        ):
            other.append(n)
    if len(other) > MAX_FILES:
        corpus.skipped_content.append(
            f"{len(other) - MAX_FILES} file(s) beyond the first {MAX_FILES}"
        )
        other = other[:MAX_FILES]
    return dex, other


def scan(
    apk: ApkArchive, table: ResourceTable | None, target_hosts: tuple[str, ...] = ()
) -> Corpus:
    corpus = Corpus(target_hosts=target_hosts)
    dex_files, other = _select(apk, corpus)
    corpus.libraries.read_markers(apk)

    if table is not None and table.strings is not None:
        strings = table.strings.raw_text()
        _scan_secrets(corpus, "resources.arsc", strings)
        _scan_urls(corpus, "resources.arsc", strings)
        corpus.files_scanned += 1

    for name in dex_files:
        try:
            data = apk.read(name)
        except Incomplete as e:
            _add_unique(corpus.skipped_code, str(e), 10)
            continue
        corpus.dex_files.append(name)
        corpus.files_scanned += 1
        _scan_secrets(corpus, name, data)
        _scan_urls(corpus, name, data)
        corpus.libraries.scan(name, data)
        try:
            for why in _scan_dex(corpus, name, data, apk.check_deadline):
                _add_unique(corpus.skipped_code, f"{name} was not read whole: {why}", 10)
        except Incomplete as e:
            _add_unique(corpus.skipped_code, f"{name}: {e}", 10)
        except (DexError, ValueError, IndexError, struct.error) as e:
            _add_unique(corpus.skipped_code, f"{name} could not be parsed ({type(e).__name__})", 10)

    for name in other:
        try:
            data = apk.read(name, MAX_ASSET_BYTES)
        except Incomplete as e:
            _add_unique(corpus.skipped_content, str(e), 10)
            continue
        corpus.files_scanned += 1
        _scan_secrets(corpus, name, data)
        if name.endswith(".so"):
            corpus.libraries.scan(name, data)
        if not _PROSE_FILE.search(name.rsplit("/", 1)[-1]):
            _scan_urls(corpus, name, data)
    return corpus
