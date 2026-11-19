"""One pass over what an APK ships: its code, resource strings, assets and
native libraries.

Each file is read once and handed to every scanner that cares, so a large app
costs one inflation per file:

  - byte patterns for credentials, URLs and cipher names, run on the raw bytes
    (a string in a DEX or a shared library is its bytes, so nothing needs
    decoding first);
  - for DEX files, the structural questions: which platform methods the code
    refers to, and whether its TLS callbacks are stubs.

Which files: all of them, but the ones that cannot hold a string worth
finding (pictures, sound, fonts). An app keeps its secrets wherever its
framework keeps its code — .NET assemblies at the root, a web bundle zipped in
assets, a file with no extension — so nothing is chosen by directory or by
extension. Text stored as UTF-16 (a .NET assembly's strings, an older binary
XML file) is read as well; an archive inside the APK is opened, one level
deep, and so are the assemblies .NET for Android ships compressed.

A file a limit refused is recorded in ``Corpus.skipped``; the checks that
depend on it then report themselves as incomplete instead of clean.
"""

from __future__ import annotations

import bisect
import hashlib
import io
import re
import struct
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field

from app import secret_patterns
from app.apk import endpoints
from app.apk.arsc import ResourceTable
from app.apk.components import Libraries
from app.apk.container import MB, ApkArchive, Incomplete, count_entries
from app.apk.dex import ClassDef, DexError, DexFile, pretty
from app.apk.owncode import is_library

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
        "lottie",
        "pdf",
        "tflite",
        "onnx",
    }
)
# Compressed in a way nothing here opens: what is inside was not searched,
# and the checks say so.
_UNREAD_COMPRESSION = {
    "br": "Brotli",
    "zst": "Zstandard",
    "xz": "xz",
    "lzma": "LZMA",
    "lz4": "LZ4",
    "bz2": "bzip2",
    "7z": "7-Zip",
    "rar": "RAR",
}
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
# Entries read from one archive inside the APK (assets/www.zip).
MAX_NESTED_FILES = 2_000
# Distinct credentials of one kind that are told apart; more are counted.
MAX_VALUES_PER_KIND = 200
MAX_SOURCES_PER_VALUE = 15
MAX_HOSTS = 400
MAX_CLASSES_LISTED = 40
# What one file may hold of each before the rest of it is left unread. A real
# file has thousands of URLs at most; one made of nothing else has millions,
# and each costs time.
MAX_URL_MATCHES = 200_000
MAX_SECRET_MATCHES = 100_000
# How often, in matches, the analysis time limit is asked while one file is
# searched: a single file can hold enough matches to outlast the limit.
_DEADLINE_EVERY = 4_096
# Text found stored as UTF-16 in one file, as bytes: enough for every string
# of a large assembly.
MAX_WIDE_TEXT = 16 * MB
# Call sites of Cipher.getInstance read in one DEX file.
MAX_CIPHER_CALLS = 20_000


# The host of a URL, after any user:password@ in front of it.
_URL = re.compile(
    rb"(https?|wss?)://(?:[A-Za-z0-9._%+\-]{1,64}(?::[^@\s/\"'<>\x00-\x1f]{0,64})?@)?"
    rb"([A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?)(:\d{1,5})?"
)
# What follows the host in a URL: its path and query, as far as they go.
_URL_TAIL = re.compile(rb"/[A-Za-z0-9_\-./%{}~+=:@,$!*'()?&]{0,300}")
MAX_URLS = 4000
_FIREBASE = re.compile(
    rb"https://([a-z0-9\-]{3,60})(?:\.firebaseio\.com|\.[a-z0-9\-]+\.firebasedatabase\.app)"
)
# A whole DEX string that is a cipher transformation and nothing else: an
# algorithm with its mode and padding, or a password-based scheme by its full
# name. The byte before it is its length. A bare "DES" or "RC4" is not one of
# these: it is also a key algorithm, a column name, an enum constant, and is
# only reported where it is the argument of Cipher.getInstance.
_CIPHER = re.compile(
    rb"((?i:AES|DES|DESede|TripleDES|Blowfish|RC2|RC4|ARCFOUR|RSA)"
    rb"/[A-Za-z0-9]{2,12}/[A-Za-z0-9\-]{3,24}|(?i:PBEWith)[A-Za-z0-9_]{6,40})\x00"
)
# Ciphers that are broken or deprecated whatever the mode.
_BROKEN_CIPHERS = frozenset({"DES", "RC2", "RC4", "ARCFOUR", "DESEDE", "TRIPLEDES"})
# Block ciphers whose provider default, when no mode is named, is ECB.
_ECB_BY_DEFAULT = frozenset({"AES", "BLOWFISH"})
_PBE_WEAK = re.compile(r"DES|RC2|RC4")

# Text stored as UTF-16: a run of printable ASCII characters, each followed by
# a zero byte. A .NET assembly keeps its string literals this way, and so does
# binary XML built by older tools.
_WIDE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){8,}")
_WIDE_URL = "://".encode("utf-16-le")
_WIDE_ANCHORS = tuple(
    dict.fromkeys(
        anchor.decode("ascii", "replace").encode("utf-16-le")
        for pattern in secret_patterns.SECRET_PATTERNS
        for anchor in pattern.anchors
    )
)

# Signature files: digests of every other file, and the certificate.
_SIGNATURE_FILE = re.compile(r"^META-INF/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC))$", re.IGNORECASE)
# Licence and documentation files shipped next to the code.
_PROSE_FILE = re.compile(
    r"(?i)(licen[sc]e|notice|readme|changelog|copying|authors|third[-_]?party)"
)

_TLS_METHODS = frozenset({"checkServerTrusted", "verify", "onReceivedSslError", "proceed"})
# What the Kotlin compiler puts at the top of a method for each parameter
# declared non-null: a check that it is not null, and nothing else.
_KOTLIN_INTRINSICS = "Lkotlin/jvm/internal/Intrinsics;"
_NULL_CHECKS = frozenset({"checkNotNullParameter", "checkParameterIsNotNull"})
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

# Calls that are asked "which class makes them?", by the class and method
# called: the question each answers. A WebView subclass is not listed by name,
# so addJavascriptInterface is asked for by its name alone, below.
_LOG = "Landroid/util/Log;"
_LOG_METHODS = frozenset({"v", "d", "i", "w", "e", "wtf", "println"})
_KEY_SPEC = "Ljavax/crypto/spec/SecretKeySpec;"
_ENVIRONMENT = "Landroid/os/Environment;"
_SHARED_STORAGE = frozenset({"getExternalStorageDirectory", "getExternalStoragePublicDirectory"})
_WEB_SETTINGS = "Landroid/webkit/WebSettings;"
_PBE_SPEC = "Ljavax/crypto/spec/PBEKeySpec;"
_CALLED_CLASSES = frozenset({_LOG, _KEY_SPEC, _PBE_SPEC, _ENVIRONMENT, _WEB_SETTINGS})
# Calls that hand on what they are given in another form: a string's bytes,
# what Base64 or hexadecimal text decodes to, a copy of an array. What comes
# out of one is still the constant that went in.
_SAME_VALUE = frozenset(
    {
        "getBytes", "toCharArray", "toString", "valueOf", "trim", "intern", "decode",
        "decodeBase64", "decodeHex", "parseHexBinary", "hexStringToByteArray", "copyOf",
        "copyOfRange", "clone",
    }
)  # fmt: skip
# In a method that writes to the log, a string that says what is written.
_SENSITIVE_WORD = re.compile(
    r"(?i)passw|passphrase|pwd\b|secret|token|credential|api[_-]?key|session|cookie|"
    r"authori[sz]ation|bearer|login|account|card ?(?:number|no)|cvv|\bpin\b|\bssn\b|\botp\b"
)
# Passes over the methods of one class while a constant is followed through
# its fields and from one of its methods into another.
MAX_FOLLOW_ROUNDS = 5
# Call sites looked at in one DEX file, over all the questions.
MAX_CALL_SITES = 400_000
# Classes that build a key whose string constants are read.
MAX_KEY_CLASSES = 60
MAX_HARDCODED_KEYS = 40
# A string as long as an AES key (16, 24 or 32 bytes), or as one written in
# hexadecimal.
_KEY_LENGTHS = frozenset({16, 24, 32})
_HEX_KEY = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{48}|[0-9a-fA-F]{64})$")
# Of that length and plainly something else: a path, a media type, a dotted
# or underscored name, a camel-case one. Words with spaces are not left out:
# a passphrase is a key, and reads like a sentence.
_NOT_A_KEY = re.compile(
    r"^[A-Za-z]+(?:[./_:-][A-Za-z0-9]+)+$|^[A-Za-z][a-z0-9]+(?:[A-Z][a-z0-9]+)+$|^[A-Z]+$|^[a-z]+$"
    # An algorithm's name, which a class that builds a key is full of.
    r"|^(?i:PBE|PBKDF|Hmac|SHA|AES|DES|RSA|EC)[A-Za-z0-9]*$"
)


@dataclass
class SecretHit:
    """One distinct credential: never its value, only what tells it apart."""

    masked: str
    # A short hash of the value. Two keys of one kind are two findings, and
    # the same key in the next build is the same finding.
    digest: str
    sources: list[str] = field(default_factory=list)  # the files it was found in
    count: int = 0


@dataclass
class KeyHit:
    """One constant that is, or may be, an encryption key: never its value."""

    masked: str
    digest: str
    classes: list[str] = field(default_factory=list)
    source: str = ""  # the DEX file
    # How it is known: "key" — followed to the key of a SecretKeySpec;
    # "password" — followed to the password of a PBEKeySpec; "" — not
    # followed: a string as long as a key in a class that builds one.
    followed: str = ""


def secret_digest(kind: str, value: bytes) -> str:
    """What identifies one credential without being it: the start of a SHA-256
    over its kind and value."""
    return hashlib.sha256(b"apk-secret\x00" + kind.encode() + b"\x00" + value).hexdigest()[:12]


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
    # Files searched only in part for URLs, and for credentials: more matches
    # in one file than are read.
    skipped_urls: list[str] = field(default_factory=list)
    skipped_secrets: list[str] = field(default_factory=list)

    # kind -> the distinct credentials of that kind, by digest.
    secrets: dict[str, dict[str, SecretHit]] = field(default_factory=dict)
    secret_totals: dict[str, int] = field(default_factory=dict)
    # kind -> occurrences of values beyond the MAX_VALUES_PER_KIND told apart.
    secret_untracked: dict[str, int] = field(default_factory=dict)
    keystore_files: list[str] = field(default_factory=list)

    # Hosts named with a cleartext URL (http:// or ws://): host -> file it is in.
    http_hosts: dict[str, str] = field(default_factory=dict)
    # Of those, the ones only ever named with ws://.
    ws_only_hosts: set[str] = field(default_factory=set)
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
    # Path prefixes of the packages the manifest says are the app's own
    # ("com/example/shop/"); see app/apk/owncode.py.
    own_prefixes: tuple[str, ...] = ()
    # The app's own classes that write to the system log, that ask for shared
    # external storage, and that switch JavaScript on in a WebView.
    log_classes: list[str] = field(default_factory=list)
    shared_storage_classes: list[str] = field(default_factory=list)
    js_enabled_classes: list[str] = field(default_factory=list)
    # Of those, the ones seen to switch it on (the rest: a value not read).
    js_on_classes: list[str] = field(default_factory=list)
    # In the methods that log: the strings that name something sensitive, as
    # "class: 'string'".
    log_sensitive: list[str] = field(default_factory=list)
    # The classes that call addJavascriptInterface, whoever's they are.
    js_interface_callers: list[str] = field(default_factory=list)
    # String constants as long as a key, in a class that builds a
    # SecretKeySpec: by digest.
    hardcoded_keys: dict[str, KeyHit] = field(default_factory=dict)
    weak_ciphers: dict[str, str] = field(default_factory=dict)  # transformation -> dex file
    # Of those, the ones read at a call of Cipher.getInstance (the rest are
    # strings of a file that calls it somewhere).
    cipher_calls: set[str] = field(default_factory=set)
    # URLs already looked at, as written, so that one repeated a million times
    # is examined once.
    seen_urls: set[bytes] = field(default_factory=set, repr=False)
    native_abis: list[str] = field(default_factory=list)
    # Third-party libraries and their versions, by the markers builds leave.
    libraries: Libraries = field(default_factory=Libraries)


def _add_unique(items: list[str], value: str, limit: int = MAX_CLASSES_LISTED) -> None:
    if value and value not in items and len(items) < limit:
        items.append(value)


def _no_deadline() -> None:
    return None


def _scan_secrets(
    corpus: Corpus,
    source: str,
    data: bytes,
    check_deadline: Callable[[], None] = _no_deadline,
) -> None:
    for n, (kind, value) in enumerate(secret_patterns.find(data)):
        if n % _DEADLINE_EVERY == 0:
            check_deadline()
        if n >= MAX_SECRET_MATCHES:
            _add_unique(
                corpus.skipped_secrets,
                f"{source} holds more than {MAX_SECRET_MATCHES:,} strings shaped like a "
                "credential: the rest of it was not searched",
                10,
            )
            break
        corpus.secret_totals[kind] = corpus.secret_totals.get(kind, 0) + 1
        values = corpus.secrets.setdefault(kind, {})
        digest = secret_digest(kind, value)
        hit = values.get(digest)
        if hit is None:
            if len(values) >= MAX_VALUES_PER_KIND:
                corpus.secret_untracked[kind] = corpus.secret_untracked.get(kind, 0) + 1
                continue
            hit = values[digest] = SecretHit(secret_patterns.mask(value), digest)
        hit.count += 1
        if source not in hit.sources and len(hit.sources) < MAX_SOURCES_PER_VALUE:
            hit.sources.append(source)


def _is_endpoint(host: str, target_hosts: tuple[str, ...] = (), written: str = "") -> bool:
    """``written`` is the host as it stands in the file, capitals and all."""
    if any(host == t or host.endswith("." + t) for t in target_hosts):
        return True  # a target's own name or address, whatever it looks like
    return endpoints.is_backend(written or host)


def _scan_urls(
    corpus: Corpus,
    source: str,
    data: bytes,
    check_deadline: Callable[[], None] = _no_deadline,
) -> None:
    if b"://" not in data:
        return
    # host as written -> (lower-cased, whether it is an endpoint): a file names
    # few hosts, many times each.
    verdicts: dict[bytes, tuple[str, bool]] = {}
    for n, m in enumerate(_URL.finditer(data)):
        # One file can hold millions of URLs: the time limit is asked as they
        # go by, not once per file, and past a count the rest are left.
        if n % _DEADLINE_EVERY == 0:
            check_deadline()
        if n >= MAX_URL_MATCHES:
            _add_unique(
                corpus.skipped_urls,
                f"{source} holds more than {MAX_URL_MATCHES:,} URLs: the rest of it was "
                "not searched for them",
                10,
            )
            break
        raw_host = m.group(2)
        verdict = verdicts.get(raw_host)
        if verdict is None:
            written = raw_host.decode("ascii", "replace")
            host = written.lower().rstrip(".")
            verdict = (host, _is_endpoint(host, corpus.target_hosts, written))
            if len(verdicts) < 50_000:
                verdicts[raw_host] = verdict
        host, is_endpoint = verdict
        if not is_endpoint:
            continue
        if len(corpus.urls) < MAX_URLS and len(corpus.seen_urls) < 4 * MAX_URLS:
            # The host is what the checks below ask about; the path after it
            # is what a tester asks about. A user and password in front of
            # the host are neither, and are not kept.
            tail = _URL_TAIL.match(data, m.end())
            base = m.group(1) + b"://" + m.group(2) + (m.group(3) or b"")
            whole = base + (tail.group(0) if tail else b"")
            # Asking whether a URL carries a credential costs twenty patterns:
            # asked once per URL, however often the file repeats it.
            if whole not in corpus.seen_urls:
                corpus.seen_urls.add(whole)
                shown = base if secret_patterns.carries_secret(whole) else whole
                url = shown.decode("ascii", "replace")
                corpus.urls.setdefault(url, source)
        scheme = m.group(1)
        if scheme in (b"http", b"ws"):
            if host not in corpus.http_hosts:
                if len(corpus.http_hosts) < MAX_HOSTS:
                    corpus.http_hosts[host] = source
                    if scheme == b"ws":
                        corpus.ws_only_hosts.add(host)
            elif scheme == b"http":
                corpus.ws_only_hosts.discard(host)
        elif len(corpus.https_hosts) < MAX_HOSTS:
            corpus.https_hosts.add(host)
    if b"firebase" in data:
        for m in _FIREBASE.finditer(data):
            url = m.group(0).decode("ascii", "replace")
            if len(corpus.firebase_databases) < 20:
                corpus.firebase_databases.setdefault(url, source)


def _wide_text(data: bytes) -> tuple[bytes, bool]:
    """(the ASCII text ``data`` stores as UTF-16, one run to a line; whether
    there was more of it than is read). Empty when the file holds nothing in
    that form that a pattern here would match."""
    if _WIDE_URL not in data and not any(anchor in data for anchor in _WIDE_ANCHORS):
        return b"", False
    out: list[bytes] = []
    size = 0
    for m in _WIDE_RUN.finditer(data):
        run = m.group(0)[::2]
        size += len(run) + 1
        if size > MAX_WIDE_TEXT:
            return b"\n".join(out), True
        out.append(run)
    return b"\n".join(out), False


def _returns_true(units: tuple[int, ...]) -> bool:
    """``const/4 vA, 1`` then ``return vA`` — the whole method."""
    return (
        len(units) == 2
        and units[0] & 0xFF == 0x12
        and units[0] >> 12 == 1
        and units[1] & 0xFF == 0x0F
    )


def _without_null_checks(units: tuple[int, ...], null_checks: set[int]) -> tuple[int, ...]:
    """``units`` without the parameter null-checks Kotlin opens a method with:
    ``const-string vA, "name"`` then ``invoke-static {p, vA}, Intrinsics.check…``,
    once per parameter. A trust manager written in Kotlin is

        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}

    which compiles to two such checks and a return: as empty as the Java one,
    and not one instruction long."""
    if not null_checks:
        return units
    i = 0
    while i < len(units):
        op = units[i] & 0xFF
        if (
            op == 0x1A  # const-string vAA, string@BBBB
            and i + 4 < len(units)
            and units[i + 2] & 0xFF == 0x71  # invoke-static {…}, method@BBBB
            and units[i + 3] in null_checks
        ):
            i += 5
        else:
            break
    return units[i:]


def _scan_dex(
    corpus: Corpus, name: str, data: bytes, check_deadline: Callable[[], None] = lambda: None
) -> list[str]:
    """Read one DEX file into ``corpus``. Returns why not all of it was read
    (empty when it was). ``check_deadline`` raises when the analysis has run
    out of time; it is asked between classes."""
    dex = DexFile(data)
    named = dex.methods_named(_TLS_METHODS | _API_METHODS | _NULL_CHECKS)
    null_checks = {
        index
        for check in _NULL_CHECKS
        for index, owner in named.get(check, ())
        if owner == _KOTLIN_INTRINSICS
    }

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
            units = _without_null_checks(dex.code(method), null_checks)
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
    _scan_calls(
        corpus, name, dex, {i for i, _ in named.get("addJavascriptInterface", ())}, check_deadline
    )
    for setting in ("setAllowUniversalAccessFromFileURLs", "setAllowFileAccessFromFileURLs"):
        if named.get(setting):
            _add_unique(corpus.file_access_methods, setting)

    cipher_methods = {
        index for index, owner in named.get("getInstance", ()) if owner == "Ljavax/crypto/Cipher;"
    }
    if cipher_methods:
        # What the code asks Cipher.getInstance for, read where it asks…
        for transformation in _cipher_arguments(dex, cipher_methods, check_deadline):
            if _is_weak_cipher(transformation, at_call=True) and len(corpus.weak_ciphers) < 30:
                corpus.weak_ciphers.setdefault(transformation, name)
                corpus.cipher_calls.add(transformation)
        # …and the strings that can only be a transformation, wherever the
        # call that uses them is (a constant held in a field, a helper).
        for m in _CIPHER.finditer(data):
            text = m.group(1)
            # The length byte in front makes it a whole string, not a substring.
            if m.start() == 0 or data[m.start() - 1] != len(text):
                continue
            transformation = text.decode("ascii")
            if _is_weak_cipher(transformation) and len(corpus.weak_ciphers) < 30:
                corpus.weak_ciphers.setdefault(transformation, name)
    return list(dex.problems)


def _is_own(corpus: Corpus, descriptor: str) -> bool:
    """Is this class under one of the packages the manifest names?"""
    return bool(corpus.own_prefixes) and descriptor[1:].startswith(corpus.own_prefixes)


def _may_be_key(value: str) -> bool:
    """Could this string constant be an encryption key? By its length alone,
    less what is plainly something else. It says where to look."""
    if _HEX_KEY.match(value):
        return True
    if len(value) not in _KEY_LENGTHS or len(value.encode("utf-8", "replace")) != len(value):
        return False
    return not _NOT_A_KEY.match(value) and len(set(value)) >= 6


def _scan_calls(
    corpus: Corpus,
    name: str,
    dex: DexFile,
    js_interface: set[int],
    check_deadline: Callable[[], None] = _no_deadline,
) -> None:
    """Which classes make the calls worth knowing the caller of: writing to
    the log, asking for shared storage, switching JavaScript on, building a
    key, exposing an object to a page.

    As with the ciphers, the calls are found by their bytes — the method's
    index is part of an invoke instruction — and then placed: the method body
    the bytes lie in says whose class it is. Bytes that only look like a call
    and lie in no method body are thereby left out."""
    questions: dict[int, str] = dict.fromkeys(js_interface, "js_interface")
    key_sinks: set[int] = set()
    password_sinks: set[int] = set()
    for (owner, method), indexes in dex.methods_of(_CALLED_CLASSES).items():
        if owner == _LOG and method in _LOG_METHODS:
            question = "log"
        elif owner in (_KEY_SPEC, _PBE_SPEC) and method == "<init>":
            question = "key"
            (key_sinks if owner == _KEY_SPEC else password_sinks).update(indexes)
        elif owner == _ENVIRONMENT and method in _SHARED_STORAGE:
            question = "storage"
        elif owner == _WEB_SETTINGS and method == "setJavaScriptEnabled":
            question = "js_enabled"
        else:
            continue
        for index in indexes:
            questions[index] = question
    if not questions:
        return
    spans = dex.code_spans(check_deadline)
    if not spans:
        return
    starts = [span[0] for span in spans]
    data = dex.data
    called = b"|".join(re.escape(struct.pack("<H", i)) for i in sorted(questions))
    # Any invoke (virtual, super, direct, static, interface) and its /range form.
    call = re.compile(rb"[\x6e-\x72\x74-\x78][\x00-\xff](?:" + called + rb")", re.DOTALL)
    callers: dict[str, set[str]] = {}
    for n, m in enumerate(call.finditer(data)):
        if n % _DEADLINE_EVERY == 0:
            check_deadline()
        if n >= MAX_CALL_SITES:
            _add_unique(
                corpus.skipped_code,
                f"{name} makes more than {MAX_CALL_SITES:,} of the calls that are looked at: "
                "the rest were not placed",
                10,
            )
            break
        at = m.start()
        if at % 2:
            continue  # instructions are 16-bit units: not one
        k = bisect.bisect_right(starts, at) - 1
        if k < 0 or at + 6 > spans[k][1]:
            continue  # in no method body
        (index,) = struct.unpack_from("<H", data, at + 2)
        callers.setdefault(questions[index], set()).add(spans[k][2])

    def bodies_of(classes: list[str]) -> dict[str, list[tuple[int, int, int]]]:
        out: dict[str, list[tuple[int, int, int]]] = {cls: [] for cls in classes}
        for start, end, cls, index in spans:
            if cls in out:
                out[cls].append((start, end, index))
        return out

    def own(question: str) -> list[str]:
        return sorted(c for c in callers.get(question, ()) if _is_own(corpus, c))[:200]

    for cls in own("storage"):
        _add_unique(corpus.shared_storage_classes, pretty(cls))

    # JavaScript: what the call is given. A WebView the code switches it off
    # in is not one that runs it.
    switch = {i for i, q in questions.items() if q == "js_enabled"}
    for cls, bodies in bodies_of(own("js_enabled")).items():
        check_deadline()
        given = _boolean_arguments(dex, bodies, switch)
        if given == {False}:
            continue
        _add_unique(corpus.js_enabled_classes, pretty(cls))
        if True in given:
            _add_unique(corpus.js_on_classes, pretty(cls))

    # The log: which classes, and what the methods that write to it say they
    # are writing.
    logs = {i for i, q in questions.items() if q == "log"}
    for cls, bodies in bodies_of(own("log")).items():
        check_deadline()
        _add_unique(corpus.log_classes, pretty(cls), 200)
        for text in _logged_words(dex, bodies, logs):
            _add_unique(corpus.log_sensitive, f"{pretty(cls)}: {text!r}", 12)
    for cls in sorted(callers.get("js_interface", ())):
        _add_unique(corpus.js_interface_callers, pretty(cls))

    # A key written into the code. In each class that builds one — the app's
    # own, and any that is not a known library's (an obfuscator moves the
    # app's code out of its package) — the constants are followed to the call
    # that makes the key. Where none arrives there, the class's strings that
    # are as long as a key are kept as places to look.
    builders = sorted(
        cls for cls in callers.get("key", ()) if _is_own(corpus, cls) or not is_library(cls[1:])
    )[:MAX_KEY_CLASSES]
    if not builders:
        return
    for cls, bodies in bodies_of(builders).items():
        check_deadline()
        followed = _follow_constants(dex, bodies, key_sinks, password_sinks)
        found: dict[bytes, str] = dict(followed)
        if not found:
            for start, end, _index in bodies:
                for text in dex.const_strings(start, end):
                    if _may_be_key(text):
                        found.setdefault(text.encode("utf-8", "replace"), "")
        for raw, how in found.items():
            digest = secret_digest("crypto_key", raw)
            hit = corpus.hardcoded_keys.get(digest)
            if hit is None:
                if len(corpus.hardcoded_keys) >= MAX_HARDCODED_KEYS:
                    continue
                hit = corpus.hardcoded_keys[digest] = KeyHit(_mask_key(raw), digest, source=name)
            hit.followed = hit.followed or how
            _add_unique(hit.classes, pretty(cls), 10)


def _boolean_arguments(
    dex: DexFile, bodies: list[tuple[int, int, int]], methods: set[int]
) -> set[bool | None]:
    """What ``methods`` (which take one boolean) are called with in these
    method bodies: True, False, or None where the value is not a constant
    loaded just before the call."""
    data = dex.data
    given: set[bool | None] = set()
    for start, end, _index in bodies:
        constants: dict[int, int] = {}
        for pos, op in dex.instructions(start, end):
            second = data[pos + 1]
            if op == 0x12:  # const/4 vA, #+B
                constants[second & 0xF] = second >> 4
            elif op == 0x13:  # const/16 vAA, #+BBBB
                constants[second] = struct.unpack_from("<H", data, pos + 2)[0]
            elif 0x6E <= op <= 0x72 or 0x74 <= op <= 0x78:
                called, passed = dex.invoke_arguments(pos, op)
                if called in methods:
                    value = constants.get(passed[1]) if len(passed) > 1 else None
                    given.add(None if value is None else value != 0)
            else:
                written = dex.written_register(pos, op)
                if written is not None:
                    constants.pop(written, None)
    return given


def _logged_words(
    dex: DexFile, bodies: list[tuple[int, int, int]], log_methods: set[int]
) -> list[str]:
    """The string constants, in the methods that write to the log, that name
    something which should not be there (a password, a token, an account)."""
    out: list[str] = []
    for start, end, _index in bodies:
        logs = any(
            (0x6E <= op <= 0x72 or 0x74 <= op <= 0x78)
            and dex.invoke_arguments(pos, op)[0] in log_methods
            for pos, op in dex.instructions(start, end)
        )
        if not logs:
            continue
        for text in dex.const_strings(start, end):
            if 3 <= len(text) <= 200 and _SENSITIVE_WORD.search(text) and text[:80] not in out:
                out.append(text[:80])
    return out[:12]


def _mask_key(raw: bytes) -> str:
    """Enough of a key to find it again in the code, and no more."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = ""
    if text and text.isprintable():
        return secret_patterns.mask(raw)
    return f"a byte array of {len(raw)} bytes, starting {raw[:2].hex()}…"


def _follow_constants(
    dex: DexFile,
    bodies: list[tuple[int, int, int]],
    key_sinks: set[int],
    password_sinks: set[int],
) -> dict[bytes, str]:
    """The constants of one class that reach the call that makes a key: the
    value, and whether it arrives as the key of a ``SecretKeySpec`` ("key")
    or as the password of a ``PBEKeySpec`` ("password").

    A constant is a string, or the bytes an array is filled with. It is
    followed from register to register through the calls that hand it on in
    another form (``getBytes``, a Base64 or hexadecimal decoder, a copy),
    into a field of the class and out again, and into another method of the
    class as its argument — which is how such code is written: the key in a
    field, turned into bytes in one method, made a key in the next.

    The instructions are read in the order they are written, not in the order
    they run: a branch is not followed. A register is forgotten as soon as
    anything else is written to it, so a constant that reaches the call was
    put there for it."""
    data = dex.data
    own = {index for _start, _end, index in bodies}
    fields: dict[int, set[bytes]] = {}
    parameters: dict[tuple[int, int], set[bytes]] = {}
    found: dict[bytes, str] = {}

    def learn(known: dict, key, values: set[bytes]) -> bool:
        have = known.setdefault(key, set())
        if values <= have or len(have) > 16:
            return False
        have |= values
        return True

    for _round in range(MAX_FOLLOW_ROUNDS):
        changed = False
        for start, end, index in bodies:
            registers, ins = dex.frame(start)
            held: dict[int, set[bytes]] = {}
            for slot in range(ins):
                given = parameters.get((index, slot))
                if given:
                    held[registers - ins + slot] = set(given)
            result: set[bytes] | None = None  # what the call just made hands back
            for pos, op in dex.instructions(start, end):
                came, result = result, None
                second = data[pos + 1]
                if op in (0x1A, 0x1B):  # const-string
                    (at,) = struct.unpack_from("<H" if op == 0x1A else "<I", data, pos + 2)
                    text = dex.string(at)
                    if text:
                        held[second] = {text.encode("utf-8", "replace")}
                    else:
                        held.pop(second, None)
                elif op in (0x07, 0x08):  # move-object
                    to = second & 0xF if op == 0x07 else second
                    source = (
                        second >> 4 if op == 0x07 else struct.unpack_from("<H", data, pos + 2)[0]
                    )
                    if held.get(source):
                        held[to] = set(held[source])
                    else:
                        held.pop(to, None)
                elif op == 0x0C:  # move-result-object
                    if came:
                        held[second] = came
                    else:
                        held.pop(second, None)
                elif 0x6E <= op <= 0x72 or 0x74 <= op <= 0x78:  # invoke
                    called, passed = dex.invoke_arguments(pos, op)
                    if called in key_sinks or called in password_sinks:
                        # (this, the key or the password, …)
                        for value in held.get(passed[1], ()) if len(passed) > 1 else ():
                            found.setdefault(value, "key" if called in key_sinks else "password")
                    elif called in own:
                        for slot, register in enumerate(passed):
                            if held.get(register):
                                changed |= learn(parameters, (called, slot), held[register])
                    elif passed and held.get(passed[0]) and dex.method_name(called) in _SAME_VALUE:
                        result = set(held[passed[0]])
                elif op == 0x26:  # fill-array-data
                    values = dex.array_data(pos)
                    if values is not None and len(values) in _KEY_LENGTHS:
                        held[second] = {values}
                    else:
                        held.pop(second, None)
                elif op in (0x54, 0x62):  # iget-object, sget-object
                    to = second & 0xF if op == 0x54 else second
                    (which,) = struct.unpack_from("<H", data, pos + 2)
                    if fields.get(which):
                        held[to] = set(fields[which])
                    else:
                        held.pop(to, None)
                elif op in (0x5B, 0x69):  # iput-object, sput-object
                    source = second & 0xF if op == 0x5B else second
                    (which,) = struct.unpack_from("<H", data, pos + 2)
                    if held.get(source):
                        changed |= learn(fields, which, held[source])
                elif op != 0x1F:  # check-cast leaves its register what it was
                    written = dex.written_register(pos, op)
                    if written is not None:
                        held.pop(written, None)
        if not changed:
            break
    return found


def _cipher_arguments(
    dex: DexFile, methods: set[int], check_deadline: Callable[[], None] = _no_deadline
) -> list[str]:
    """The string constants the code passes to ``Cipher.getInstance`` as the
    transformation, read at the calls themselves.

    The call is ``invoke-static {vC, …}, Cipher.getInstance`` and the constant
    a ``const-string vC, "…"`` a few instructions before it. The instructions
    are found by their bytes rather than by walking every method of the file:
    the method's index is part of the instruction, so only code that makes
    this call matches. A transformation that reaches the call another way (a
    field, a parameter) is not found here."""
    data = dex.data
    indexes = b"|".join(re.escape(struct.pack("<H", i)) for i in sorted(methods)[:64])
    # invoke-static with one to three arguments, or its /range form.
    call = re.compile(rb"(?:\x71[\x10\x20\x30]|\x77[\x01-\x03])(?:" + indexes + rb")", re.DOTALL)
    found: list[str] = []
    for n, m in enumerate(call.finditer(data)):
        if n % 1024 == 0:
            check_deadline()
        if n >= MAX_CIPHER_CALLS or len(found) >= 200:
            break
        at = m.start()
        if at % 2 or at + 6 > len(data):
            continue  # instructions are 16-bit units: not one
        if data[at] == 0x71:
            register = data[at + 4] & 0x0F
        else:
            (register,) = struct.unpack_from("<H", data, at + 4)
        if register > 0xFF:
            continue
        # The nearest const-string into that register, looking back a few
        # instructions: compilers load the constant right before the call.
        for back in range(4, 4 + 2 * 24, 2):
            pos = at - back
            if pos < 0x70:
                break
            if data[pos + 1] != register:
                continue
            if data[pos] == 0x1A:  # const-string vAA, string@BBBB
                (index,) = struct.unpack_from("<H", data, pos + 2)
            elif data[pos] == 0x1B and back >= 6:  # const-string/jumbo vAA, string@BBBBBBBB
                (index,) = struct.unpack_from("<I", data, pos + 2)
            else:
                continue
            value = dex.string(index)
            if value and len(value) <= 80 and value not in found:
                found.append(value)
            break
    return found


def is_dex_name(name: str) -> bool:
    """classes.dex, classes2.dex, …: the code the platform loads."""
    return bool(_DEX_NAME.match(name))


def _is_weak_cipher(transformation: str, at_call: bool = False) -> bool:
    """Does this transformation protect data badly? ``at_call`` says it was
    read as the argument of Cipher.getInstance: only there does a bare
    algorithm name mean a cipher, and its default mode."""
    algorithm, _, rest = transformation.strip().upper().partition("/")
    mode, _, padding = rest.partition("/")
    if algorithm.startswith("PBEWITH"):
        # Password-based encryption on DES, RC2 or RC4 (PBEWithMD5AndDES).
        return bool(_PBE_WEAK.search(algorithm))
    if not rest:
        if not at_call:
            return False
        # "AES" alone is AES/ECB/PKCS5Padding: the provider's default mode.
        return algorithm in _BROKEN_CIPHERS or algorithm in _ECB_BY_DEFAULT
    if algorithm in _BROKEN_CIPHERS:
        return True
    if algorithm == "RSA":
        # RSA's "ECB" is a name, not a mode; without padding it is textbook RSA.
        return padding == "NOPADDING"
    return mode == "ECB"


def _ext(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def _select(apk: ApkArchive, corpus: Corpus) -> tuple[list[str], list[str]]:
    """(DEX files, the other files to search), in a fixed order.

    Every file is searched but those that cannot hold a string worth finding:
    pictures, sound, fonts, the signature files. When there are more than the
    budget reads, the ones left out are the least likely to matter — the
    compiled layouts and drawables under res/ — and are counted."""
    names = sorted(apk.names)
    dex = [n for n in names if _DEX_NAME.match(n)]
    limit = apk.limits.max_dex_files
    if len(dex) > limit:
        corpus.skipped_code.append(f"{len(dex) - limit} DEX file(s) beyond the first {limit}")
        dex = dex[:limit]
    code = set(dex)

    abis = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") == 2})
    corpus.native_abis = abis
    abi = next((a for a in _ABI_ORDER if a in abis), abis[0] if abis else "")
    # A library is built once per processor, and one build of it is read. One
    # that exists for another processor only is read there.
    read_libraries: set[str] = set()
    tiers: tuple[list[str], list[str], list[str], list[str]] = ([], [], [], [])
    by_abi = sorted(
        (n for n in names if n.startswith("lib/") and n.count("/") == 2),
        key=lambda n: (n.split("/")[1] != abi, n),
    )
    for n in by_abi:
        base = n.rsplit("/", 1)[-1]
        if base not in read_libraries:
            read_libraries.add(base)
            tiers[1].append(n)
    native = set(by_abi)

    for n in names:
        ext = _ext(n)
        if ext in _KEYSTORE_EXT:
            _add_unique(corpus.keystore_files, n, 50)
        if n in code or n in native or n == "AndroidManifest.xml" or n == "resources.arsc":
            continue
        if ext in _SKIP_EXT or _SIGNATURE_FILE.match(n):
            continue
        if not n.startswith("res/"):
            tiers[0].append(n)  # assets, the archive's root, any other directory
        elif n.startswith(("res/raw", "res/xml")):
            tiers[2].append(n)
        else:
            tiers[3].append(n)
    other = [n for tier in tiers for n in tier]
    if len(other) > MAX_FILES:
        corpus.skipped_content.append(
            f"{len(other) - MAX_FILES:,} file(s) beyond the first {MAX_FILES:,} were not searched"
        )
        other = other[:MAX_FILES]
    return dex, other


def _unread_form(name: str, data: bytes) -> str:
    """Why the strings of this file cannot be read as they stand: it is
    compressed in a form nothing here opens. "" when they can."""
    kind = _UNREAD_COMPRESSION.get(_ext(name))
    if kind:
        return f"{name} is compressed ({kind}) and was not opened"
    return ""


def _lz4_block(
    data: bytes, start: int, size: int, check_deadline: Callable[[], None]
) -> tuple[bytes, int]:
    """One LZ4 block that starts at ``data[start]`` and inflates to exactly
    ``size`` bytes: (what it holds, where it ended). ValueError when the bytes
    are not such a block. Never more than ``size`` bytes are produced, and
    every sequence consumes input, so the work is bounded by both."""
    out = bytearray()
    pos, end = start, len(data)
    sequences = 0

    def extended(length: int, at: int) -> tuple[int, int]:
        # A length of 15 goes on in the bytes that follow, 255 at a time.
        while True:
            if at >= end:
                raise ValueError("the block is cut short")
            more = data[at]
            at += 1
            length += more
            if more != 255:
                return length, at

    while len(out) < size:
        sequences += 1
        if sequences % _DEADLINE_EVERY == 0:
            check_deadline()
        if pos >= end:
            raise ValueError("the block is cut short")
        token = data[pos]
        pos += 1
        length = token >> 4
        if length == 15:
            length, pos = extended(length, pos)
        if pos + length > end or len(out) + length > size:
            raise ValueError("a literal runs past the block")
        out += data[pos : pos + length]
        pos += length
        if len(out) == size:
            break  # the last sequence is literals only
        if pos + 2 > end:
            raise ValueError("the block is cut short")
        offset = data[pos] | (data[pos + 1] << 8)
        pos += 2
        length = token & 0x0F
        if length == 15:
            length, pos = extended(length, pos)
        length += 4
        if offset == 0 or offset > len(out) or len(out) + length > size:
            raise ValueError("a match points outside what was written")
        source = len(out) - offset
        if offset >= length:
            out += out[source : source + length]
        else:
            # The match overlaps what it writes: the last ``offset`` bytes repeat.
            out += (bytes(out[source:]) * (length // offset + 1))[:length]
    return bytes(out), pos


def _scan_assemblies(corpus: Corpus, apk: ApkArchive, name: str, data: bytes) -> None:
    """Open the .NET assemblies ``data`` holds compressed and search them.

    .NET for Android compresses each assembly with LZ4 by default, behind a
    twelve-byte header: "XALZ", an index, the size it inflates to. It ships
    them one to a file (assemblies/*.dll) or all in one store
    (assemblies.blob, libassemblies.<abi>.blob.so), so each header found in
    the file is opened where it stands. A Xamarin or MAUI app keeps its
    strings — keys and base URLs included — nowhere else."""
    failed = opened = 0
    pos = data.find(b"XALZ")
    while pos >= 0 and pos + 12 <= len(data):
        apk.check_deadline()
        if opened + failed >= MAX_NESTED_FILES:
            _add_unique(
                corpus.skipped_content,
                f"{name} holds more than {MAX_NESTED_FILES:,} compressed assemblies: "
                "the rest were not opened",
                10,
            )
            break
        (size,) = struct.unpack_from("<I", data, pos + 8)
        after = pos + 4
        if 0 < size <= min(MAX_ASSET_BYTES, apk.budget_left()):
            try:
                inner, after = _lz4_block(data, pos + 12, size, apk.check_deadline)
            except ValueError:
                failed += 1
            else:
                opened += 1
                apk.charge(len(inner))
                _scan_bytes(corpus, apk, f"{name}!/assembly {opened}"[:400], inner)
        else:
            failed += 1
        pos = data.find(b"XALZ", after)
    if failed:
        _add_unique(
            corpus.skipped_content,
            f"{name} holds {failed} compressed .NET assembl{'y' if failed == 1 else 'ies'} "
            "that could not be opened",
            10,
        )


def _scan_file(corpus: Corpus, apk: ApkArchive, name: str, data: bytes, nested: bool) -> None:
    """Search one file that is not the app's own DEX code: its bytes, and —
    one level deep — what it holds when it is an archive or a compressed
    .NET assembly."""
    is_zip = data[:4] == b"PK\x03\x04"
    is_gzip = data[:3] == b"\x1f\x8b\x08"
    if nested and (is_zip or is_gzip):
        _add_unique(
            corpus.skipped_content,
            f"{name} is an archive inside an archive and was not opened",
            10,
        )
        return
    unread = _unread_form(name, data)
    if unread:
        _add_unique(corpus.skipped_content, unread, 10)
    if is_zip:
        _scan_archive(corpus, apk, name, data)
        return
    if is_gzip:
        _scan_gzip(corpus, apk, name, data)
        return
    _scan_bytes(corpus, apk, name, data)
    if data[:4] == b"XALZ" or (b"XALZ" in data and "assembl" in name.lower()):
        _scan_assemblies(corpus, apk, name, data)


def _scan_bytes(corpus: Corpus, apk: ApkArchive, name: str, data: bytes) -> None:
    """Search bytes for credentials and URLs, as they are and as the UTF-16
    text they hold."""
    base = name.rsplit("/", 1)[-1]
    # Licences, and what a library's build left under META-INF: links to
    # documentation, never an address the app calls.
    urls = not _PROSE_FILE.search(base) and not name.startswith("META-INF/")
    _scan_secrets(corpus, name, data, apk.check_deadline)
    if urls:
        _scan_urls(corpus, name, data, apk.check_deadline)
    wide, cut = _wide_text(data)
    if cut:
        _add_unique(
            corpus.skipped_content,
            f"{name} holds more than {MAX_WIDE_TEXT // MB} MB of UTF-16 text: the rest of it "
            "was not searched",
            10,
        )
    if wide:
        _scan_secrets(corpus, name, wide, apk.check_deadline)
        if urls:
            _scan_urls(corpus, name, wide, apk.check_deadline)


def _scan_gzip(corpus: Corpus, apk: ApkArchive, name: str, data: bytes) -> None:
    limit = min(MAX_ASSET_BYTES, apk.budget_left())
    try:
        inner = zlib.decompressobj(wbits=31).decompress(data, limit + 1)
    except zlib.error:
        _add_unique(corpus.skipped_content, f"{name} could not be decompressed", 10)
        return
    apk.charge(len(inner))
    if len(inner) > limit:
        _add_unique(
            corpus.skipped_content,
            f"{name} decompresses to more than {limit // MB} MB: only that much was searched",
            10,
        )
    _scan_file(corpus, apk, name, inner[:limit], nested=True)


def _scan_archive(corpus: Corpus, apk: ApkArchive, name: str, data: bytes) -> None:
    """Search the files of a ZIP archive the APK ships (a web bundle, an
    update, a plugin), under the limits of the analysis: its entries count
    against the same byte budget, and it is opened one level deep."""

    def skip(why: str) -> None:
        _add_unique(corpus.skipped_content, why, 10)

    # Counted before zipfile builds an object for every entry it lists.
    listed = count_entries(io.BytesIO(data), MAX_NESTED_FILES)
    if listed > MAX_NESTED_FILES:
        skip(f"{name} lists more than {MAX_NESTED_FILES:,} entries and was not opened")
        return
    if listed == 0:
        # It starts like an archive and its directory cannot be found.
        skip(f"{name} is an archive that could not be opened")
        return
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, RuntimeError):
        skip(f"{name} is an archive that could not be opened")
        return
    with archive:
        infos = [i for i in archive.infolist() if not i.is_dir()]
        if len(infos) > MAX_NESTED_FILES:
            skip(f"{name} holds more than {MAX_NESTED_FILES:,} entries: the rest were not read")
        for info in infos[:MAX_NESTED_FILES]:
            apk.check_deadline()
            inner = f"{name}!/{info.filename}"[:400]
            if _ext(info.filename) in _SKIP_EXT:
                continue
            left = apk.budget_left()
            if left <= 0:
                skip(f"more than {apk.limits.max_total_bytes // MB} MB of the archive was read")
                return
            cap = min(MAX_ASSET_BYTES, left)
            if info.file_size > cap:
                skip(f"{inner} is larger than {cap // MB} MB")
                continue
            try:
                with archive.open(info) as fh:
                    # One byte more than allowed: an entry that inflates past
                    # its declared size is caught here.
                    blob = fh.read(cap + 1)
            except Exception as e:  # noqa: BLE001 — corrupt, encrypted or unsupported entry
                skip(f"{inner} could not be read ({type(e).__name__})")
                continue
            apk.charge(min(len(blob), cap))
            if len(blob) > cap:
                skip(f"{inner} is larger than {cap // MB} MB")
                continue
            corpus.files_scanned += 1
            _scan_file(corpus, apk, inner, blob, nested=True)


def scan(
    apk: ApkArchive,
    table: ResourceTable | None,
    target_hosts: tuple[str, ...] = (),
    manifest_text: bytes = b"",
    own_prefixes: tuple[str, ...] = (),
) -> Corpus:
    """``manifest_text`` is the manifest's own string values (the file itself
    is UTF-16 and binary): searched for credentials like any other file.
    ``own_prefixes`` are the packages the manifest says are the app's own
    (app/apk/owncode.py)."""
    corpus = Corpus(target_hosts=target_hosts, own_prefixes=own_prefixes)
    dex_files, other = _select(apk, corpus)
    corpus.libraries.read_markers(apk)

    if manifest_text:
        _scan_secrets(corpus, "AndroidManifest.xml", manifest_text)

    try:
        if table is not None and table.strings is not None:
            # A window of the string data at a time: the whole pool, transcoded
            # in one piece, cost several times its size in memory.
            for window in table.strings.text_windows():
                apk.check_deadline()
                _scan_secrets(corpus, "resources.arsc", window, apk.check_deadline)
                _scan_urls(corpus, "resources.arsc", window, apk.check_deadline)
            corpus.files_scanned += 1
    except Incomplete as e:
        _add_unique(corpus.skipped_content, f"the resource strings were not all searched: {e}", 10)

    for name in dex_files:
        try:
            data = apk.read(name)
        except Incomplete as e:
            _add_unique(corpus.skipped_code, str(e), 10)
            continue
        corpus.dex_files.append(name)
        corpus.files_scanned += 1
        try:
            _scan_secrets(corpus, name, data, apk.check_deadline)
            _scan_urls(corpus, name, data, apk.check_deadline)
            corpus.libraries.scan(name, data)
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
        try:
            if name.endswith(".so"):
                corpus.libraries.scan(name, data)
            _scan_file(corpus, apk, name, data, nested=False)
        except Incomplete as e:
            _add_unique(corpus.skipped_content, f"{name}: {e}", 10)
    return corpus
