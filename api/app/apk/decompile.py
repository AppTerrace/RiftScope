"""Decompile an APK with jadx and apktool, and choose the code worth reading.

jadx turns the DEX bytecode back into Java; apktool decodes the manifest and
the XML resources. Both are command-line tools run as subprocesses on the
executor, like Nuclei: when one is not installed the stage says so and the
analysis carries on without it.

The APK is hostile input and the decompilers are large programs reading it.
Each runs with a time limit and a heap limit, in a private directory that is
removed afterwards, with nothing of this process's environment but a PATH.
What they wrote is read with bounds on files and bytes.

An app decompiles to tens of thousands of files, most of them libraries. Two
things are taken from them:

  - **excerpts** for review (:func:`select_excerpts`): the app's own classes,
    ranked by how much security-relevant code they hold, cut down to the lines
    around that code and numbered — small enough to hand to the AI layer, and
    stored with secrets masked;
  - **endpoints** (:func:`find_endpoints`): the paths of the app's API client
    (Retrofit's ``@GET("users/{id}")``) and the URLs in its code, for
    app/apk/endpoints.py.
"""

from __future__ import annotations

import atexit
import bisect
import collections
import contextlib
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from app import workdirs
from app.apk.endpoints import EndpointSet
from app.config import get_settings
from app.redaction import redact

log = logging.getLogger("riftscope.apk.decompile")

MB = 1024 * 1024
MAX_FILES_WALKED = 150_000
MAX_SOURCE_BYTES = 2 * MB  # one source file; a larger one is generated code
MAX_SCANNED_BYTES = 400 * MB  # all the source read for one analysis
CONTEXT_LINES = 12

# Packages that are libraries in every app. A class under one of these is not
# the app's own code unless the app's package says otherwise.
_LIBRARY_PREFIXES = (
    "android/", "androidx/", "kotlin/", "kotlinx/", "java/", "javax/", "dalvik/",
    "com/google/", "com/android/", "com/facebook/", "com/squareup/", "com/bumptech/",
    "com/airbnb/", "com/fasterxml/", "com/microsoft/", "com/amazonaws/", "com/crashlytics/",
    "okhttp3/", "okio/", "retrofit2/", "io/reactivex/", "io/grpc/", "io/ktor/", "io/netty/",
    "io/flutter/", "io/sentry/", "io/realm/", "org/apache/", "org/json/", "org/jetbrains/",
    "org/intellij/", "org/slf4j/", "org/bouncycastle/", "org/chromium/", "org/koin/",
    "org/kodein/", "org/greenrobot/", "org/xmlpull/", "org/w3c/", "org/joda/", "org/jsoup/",
    "coil/", "coil3/", "dagger/", "javassist/", "timber/", "rx/", "bolts/", "butterknife/",
    "com/unity3d/", "com/onesignal/", "com/adjust/", "com/appsflyer/", "com/braze/",
    "com/stripe/", "com/paypal/", "com/tencent/", "com/huawei/", "com/samsung/",
    "com/github/", "com/jakewharton/", "com/swmansion/", "com/reactnativecommunity/",
    "com/segment/", "com/amplitude/", "com/mixpanel/", "com/bugsnag/", "com/nimbusds/",
    "com/auth0/", "io/jsonwebtoken/", "io/branch/", "net/sqlcipher/", "org/conscrypt/",
    "org/webrtc/", "expo/",
)  # fmt: skip
# What a file under the manifest's own packages gets on top of its signals.
# Not a condition: R8 moves an app's code out of its package (a2/b.java), and
# a multi-module app's code was never all under its application id.
_OWN_PACKAGE_BONUS = 4

# What makes a file worth a reviewer's time: (label, weight, pattern).
_SIGNALS: tuple[tuple[str, int, re.Pattern[str]], ...] = tuple(
    (label, weight, re.compile(pattern))
    for label, weight, pattern in (
        ("WebView JavaScript bridge", 5, r"addJavascriptInterface|setJavaScriptEnabled\(\s*true"),
        ("WebView file access", 4, r"setAllowFileAccess|setAllowUniversalAccessFromFileURLs"),
        ("TLS trust decision", 6, r"X509TrustManager|HostnameVerifier|checkServerTrusted"
                                   r"|onReceivedSslError|setHostnameVerifier"),
        ("cipher or key", 4, r"Cipher\.getInstance|SecretKeySpec|IvParameterSpec|KeyGenerator"),
        ("weak hash or RNG", 3, r"MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"|new Random\("),
        ("SQL built from text", 5, r"rawQuery\(|execSQL\("),
        ("command or code loading", 6, r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder"
                                        r"|DexClassLoader|PathClassLoader"),
        ("file or storage access", 2, r"getExternalStorage|openFileOutput|MODE_WORLD_"
                                      r"|getSharedPreferences"),
        ("intent handling", 3, r"getIntent\(\)|getParcelableExtra|getStringExtra"
                               r"|PendingIntent\.get|sendBroadcast\("),
        ("content provider", 3, r"extends ContentProvider|openFile\(|ParcelFileDescriptor"),
        ("credentials", 4, r"(?i)password|passwd|api[_-]?key|secret|bearer|authorization"
                           r"|access[_-]?token|refresh[_-]?token"),
        ("HTTP client", 2, r"OkHttpClient|HttpURLConnection|Retrofit\.Builder|\"http://"),
        ("deserialization", 4, r"ObjectInputStream|readObject\(|readSerializable\("),
        ("logging", 1, r"Log\.[dviwe]\(|printStackTrace\("),
        ("deep link or URL loading", 3, r"loadUrl\(|Uri\.parse\(|getData\(\)"),
        ("biometric or keystore", 2, r"BiometricPrompt|KeyStore\.getInstance|KeyguardManager"),
    )
)  # fmt: skip

_RETROFIT = re.compile(
    r"@(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\(\s*(?:value\s*=\s*)?\"([^\"\n]{1,300})\""
)
_RETROFIT_HTTP = re.compile(
    r"@HTTP\([^)]{0,200}?method\s*=\s*\"([A-Za-z]{3,7})\"[^)]{0,200}?path\s*=\s*\"([^\"\n]{1,300})\""
)
_URL = re.compile(r"https?://[A-Za-z0-9][^\s\"'<>\\`^|]{2,300}")


class DecompileError(Exception):
    """A decompiler could not be run at all. The message is shown on the stage."""


# The decompilers this process has running, by process group. Each is started
# in a session of its own, so nothing ends it when this process does: a worker
# that was stopped left a JVM working for minutes on a job nobody waited for.
# They are ended from the executor's shutdown (app/apk/pipeline.py), and when
# the interpreter exits.
_RUNNING: set[int] = set()
_RUNNING_LOCK = threading.Lock()
_STOPPING = threading.Event()


def _kill_running() -> int:
    with _RUNNING_LOCK:
        groups = list(_RUNNING)
    for group in groups:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(group, 9)
    return len(groups)


def stop() -> int:
    """End every decompiler this process started, and start no more: the
    executor is shutting down. Returns how many were ended."""
    _STOPPING.set()
    return _kill_running()


def stopping() -> bool:
    return _STOPPING.is_set()


def resume() -> None:
    """Allow decompilers to be started again (after :func:`stop`)."""
    _STOPPING.clear()


atexit.register(stop)


@dataclass
class Tool:
    name: str
    path: str | None  # None = not installed

    @property
    def available(self) -> bool:
        return self.path is not None


def tools() -> dict[str, Tool]:
    """jadx and apktool as this process finds them."""
    s = get_settings()
    return {
        "jadx": Tool("jadx", shutil.which(s.jadx_path)),
        "apktool": Tool("apktool", shutil.which(s.apktool_path)),
    }


def available() -> bool:
    return get_settings().apk_decompile and tools()["jadx"].available


@dataclass
class Decompiled:
    """What the decompilers left on disk, until the caller is done with it."""

    root: str
    sources: str | None  # jadx's Java, or None when jadx did not run
    resources: str | None  # apktool's decoded tree, or None
    notes: list[str] = field(default_factory=list)
    seconds: dict[str, float] = field(default_factory=dict)


# Lines of a JVM's output that are not the reason it stopped: stack frames, the
# count of frames left out, and the JVM naming the options it was given.
_NOT_A_REASON = re.compile(
    r"^(?:at\s|\.\.\.\s*\d+\s+(?:more|common frames omitted)|Picked up _?JAVA_)"
)


def _reason(tail: str) -> str:
    """The line of a decompiler's output that says why it stopped. Both end on a
    Java stack trace, whose last line is a frame: the reason is the innermost
    ``Caused by``, or else the last line that is not part of a trace."""
    raw = [line.strip() for line in tail.splitlines() if line.strip()]
    if not raw:
        return "no output"
    lines = [line for line in raw if not _NOT_A_REASON.match(line)]
    for line in reversed(lines):
        if line.startswith("Caused by:"):
            return line.removeprefix("Caused by:").strip()[:200]
    return (lines or raw)[-1][:200]


def _jvm_home(home: str) -> tuple[dict[str, str], str]:
    """Make the private directory the home of a decompiler's JVM. Returns the
    environment that says so, and the JVM options that do.

    A JVM takes ``user.home`` from the account's passwd entry, not from $HOME,
    and both tools keep files under it: jadx its configuration and cache, made
    before it reads the APK, and apktool its framework store. The account a
    container runs as often has no home directory (the image's service user
    does not). jadx then stops there; apktool falls back to the shared
    temporary directory. So each is pointed into the private directory by the
    names it reads, and ``user.home`` with them for anything else that asks.
    Their temporary files go there too, to be removed with it.
    """
    dirs = {
        "XDG_CONFIG_HOME": os.path.join(home, ".config"),
        "XDG_CACHE_HOME": os.path.join(home, ".cache"),
        "XDG_DATA_HOME": os.path.join(home, ".local", "share"),  # apktool's frameworks
        "JADX_CONFIG_DIR": os.path.join(home, ".config", "jadx"),
        "JADX_CACHE_DIR": os.path.join(home, ".cache", "jadx"),
        "JADX_TMP_DIR": os.path.join(home, "tmp"),
        "TMPDIR": os.path.join(home, "tmp"),
    }
    for path in dirs.values():
        os.makedirs(path, exist_ok=True)
    # _JAVA_OPTIONS is split on whitespace, with no quoting: a path with a space
    # in it is left to the variables above.
    options = (
        ""
        if any(ch.isspace() for ch in home)
        else f" -Duser.home={home} -Djava.io.tmpdir={dirs['TMPDIR']}"
    )
    return dirs, options


def _run(
    argv: list[str], *, timeout: float, home: str, heap_mb: int, disk_mb: int = 4096
) -> tuple[int, str, bool]:
    """Run one decompiler. Returns (exit code, the end of its output, whether
    the time limit ended it). It is also ended when what it has written under
    ``home`` passes ``disk_mb``; its output then ends on a line saying so."""
    dirs, home_options = _jvm_home(home)
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": home,
        "LANG": "C.UTF-8",
        **dirs,
        # Both tools are JVM programs; this caps their heap.
        "JAVA_OPTS": f"-Xmx{heap_mb}m -XX:+UseSerialGC",
        # Read by every JVM, whatever script starts it.
        "_JAVA_OPTIONS": f"-Xmx{heap_mb}m{home_options}",
    }
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        env["JAVA_HOME"] = java_home
    if _STOPPING.is_set():
        raise DecompileError("the executor is shutting down")
    try:
        proc = subprocess.Popen(  # noqa: S603 — fixed argv, no shell
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            cwd=home,
            env=env,
            text=True,
            errors="replace",
            start_new_session=True,  # its children end with it
        )
    except OSError as e:
        raise DecompileError(f"{os.path.basename(argv[0])} could not be started: {e}") from e
    with _RUNNING_LOCK:
        _RUNNING.add(proc.pid)  # its process group: it leads a session of its own
    if _STOPPING.is_set():  # the shutdown passed between the check and the start
        _kill_running()
    # Its output is read as it comes and only the end is kept: a decompiler
    # prints a line per class, and what it prints is derived from the APK.
    tail: collections.deque[str] = collections.deque(maxlen=400)

    def pump() -> None:
        assert proc.stdout is not None  # noqa: S101 — a pipe was asked for
        for line in proc.stdout:
            tail.append(line[:2000])

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()
    timed_out = False
    stopped = ""
    deadline = time.monotonic() + timeout
    next_measure = time.monotonic() + _MEASURE_EVERY
    while proc.poll() is None:
        now = time.monotonic()
        if now >= deadline:
            timed_out = True
        elif now >= next_measure:
            next_measure = now + _MEASURE_EVERY
            # The APK is hostile input: an archive of a few megabytes can ask
            # for hundreds of gigabytes when every entry is written out.
            if _dir_bytes(home) > disk_mb * 1024 * 1024:
                stopped = (
                    f"stopped by RiftScope: it had written more than {disk_mb} MB "
                    "(RS_APK_DECOMPILE_DISK_MB)"
                )
        if timed_out or stopped:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, 9)
            break
        time.sleep(0.2)
    proc.wait()
    with _RUNNING_LOCK:
        _RUNNING.discard(proc.pid)
    reader.join(5)
    out = "".join(tail)
    if stopped:
        out += f"\n{stopped}\n"
    # Enough of the end to hold a whole stack trace, exception line included.
    return proc.returncode, out[-8000:], timed_out


# How often the working directory is measured while a decompiler runs.
_MEASURE_EVERY = 3.0


def _dir_bytes(root: str) -> int:
    """What is on disk under ``root`` (links are not followed)."""
    total = 0
    for base, _dirs, files in os.walk(root):
        for name in files:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(base, name)).st_size
    return total


@contextlib.contextmanager
def decompile(apk_path: str, *, seconds: float | None = None) -> Iterator[Decompiled]:
    """Decompile the APK into a private directory, removed when the block ends.
    Raises :class:`DecompileError` only when jadx is not installed or cannot be
    started; a decompiler that fails part-way leaves what it wrote, and a note."""
    settings = get_settings()
    found = tools()
    if not found["jadx"].path:
        raise DecompileError("jadx is not installed on this host")
    budget = float(seconds if seconds is not None else settings.apk_decompile_seconds)
    deadline = time.monotonic() + budget
    root = tempfile.mkdtemp(prefix=workdirs.prefix("decompile"))
    result = Decompiled(root=root, sources=None, resources=None)
    try:
        src = os.path.join(root, "jadx")
        started = time.monotonic()
        code, tail, timed_out = _run(
            [
                found["jadx"].path,
                "--no-res",  # resources are apktool's part
                "--no-debug-info",
                "--show-bad-code",  # a method jadx could not rebuild is still worth reading
                "-j",
                str(max(1, min(4, os.cpu_count() or 1))),
                "-d",
                src,
                apk_path,
            ],
            # jadx gets most of the time; apktool needs little.
            timeout=max(10.0, budget * 0.8),
            home=root,
            heap_mb=settings.apk_decompile_memory_mb,
            disk_mb=settings.apk_decompile_disk_mb,
        )
        result.seconds["jadx"] = round(time.monotonic() - started, 1)
        if _STOPPING.is_set():
            # Ended by the shutdown: what it had written is not the app.
            raise DecompileError("the executor is shutting down")
        sources = os.path.join(src, "sources")
        if os.path.isdir(sources):
            result.sources = sources
        if "stopped by RiftScope" in tail:
            result.notes.append(f"jadx was {_reason(tail)}; what it had written is used")
        elif timed_out:
            result.notes.append(
                f"jadx was stopped at its time limit ({budget * 0.8:.0f} s); "
                "what it had written is used"
            )
        elif result.sources is None:
            result.notes.append(f"jadx wrote no source (exit code {code}): {_reason(tail)}")
            log.warning("jadx wrote no source (exit code %s); its output ended:\n%s", code, tail)
        # jadx exits non-zero when some classes did not decompile: not a failure.

        left = deadline - time.monotonic()
        if found["apktool"].path and left > 10:
            res = os.path.join(root, "apktool")
            started = time.monotonic()
            code, tail, timed_out = _run(
                # -s: no smali; the code is jadx's part. --no-assets: only the
                # manifest and res/xml are read from this tree, and assets are
                # where an archive keeps what is large.
                [found["apktool"].path, "d", "-f", "-s", "--no-assets", "-o", res, apk_path],
                timeout=left,
                home=root,
                heap_mb=settings.apk_decompile_memory_mb,
                disk_mb=settings.apk_decompile_disk_mb,
            )
            result.seconds["apktool"] = round(time.monotonic() - started, 1)
            if os.path.isfile(os.path.join(res, "AndroidManifest.xml")):
                result.resources = res
            elif timed_out:
                result.notes.append("apktool was stopped at the time limit")
            else:
                result.notes.append(f"apktool decoded nothing (exit code {code}): {_reason(tail)}")
                log.warning(
                    "apktool decoded nothing (exit code %s); its output ended:\n%s", code, tail
                )
        elif not found["apktool"].path:
            result.notes.append("apktool is not installed: the decoded resources were not read")
        yield result
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ── Reading what was decompiled ──────────────────────────────────────────────


def _is_library(rel: str) -> bool:
    return rel.startswith(_LIBRARY_PREFIXES)


def _own_prefixes(package: str, components: list[str]) -> tuple[str, ...]:
    """Directory prefixes the manifest says are the app's own: its package, and
    the packages of the components it declares (an app's code is often not
    under its application id). Code elsewhere may be the app's too."""
    names = [package, *components]
    prefixes: list[str] = []
    for name in names:
        parts = [p for p in name.split(".") if p]
        if len(parts) < 2:
            continue
        # com.example.shop.ui.Main -> com/example/shop/ ; two segments at least.
        depth = min(len(parts) - (0 if name == package else 1), 3)
        prefix = "/".join(parts[: max(2, depth)]) + "/"
        if prefix not in prefixes and not _is_library(prefix):
            prefixes.append(prefix)
    return tuple(prefixes)


def _walk_sources(sources: str) -> Iterator[tuple[str, str, int]]:
    """(relative path, absolute path, size) of the source files, bounded."""
    seen = 0
    for base, dirs, files in os.walk(sources):
        dirs.sort()
        for name in sorted(files):
            if not name.endswith((".java", ".kt")):
                continue
            seen += 1
            if seen > MAX_FILES_WALKED:
                return
            path = os.path.join(base, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            yield os.path.relpath(path, sources).replace(os.sep, "/"), path, size


def _read(path: str, limit: int = MAX_SOURCE_BYTES) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


@dataclass
class Review:
    """What was chosen for review, and what it was chosen from."""

    excerpts: list[dict[str, Any]] = field(default_factory=list)
    endpoints: EndpointSet = field(default_factory=EndpointSet)
    stats: dict[str, Any] = field(default_factory=dict)


def _excerpt(text: str, hits: list[int], budget: int) -> tuple[str, bool]:
    """The numbered lines around ``hits`` (0-based line numbers), within
    ``budget`` characters. Returns (text, whether lines were left out)."""
    lines = text.splitlines()
    keep: list[int]
    if len(text) <= budget:
        keep = list(range(len(lines)))
    else:
        wanted: set[int] = set()
        for line in hits:
            first = max(0, line - CONTEXT_LINES)
            wanted.update(range(first, min(len(lines), line + CONTEXT_LINES + 1)))
        keep = sorted(wanted) or list(range(min(len(lines), 120)))
    out: list[str] = []
    size = 0
    last = -1
    cut = len(text) > budget
    for n in keep:
        row = f"{n + 1:>5}: {lines[n][:400]}"
        if size + len(row) + 1 > budget:
            cut = True
            break
        if last >= 0 and n != last + 1:
            out.append("     …")
        out.append(row)
        size += len(row) + 1
        last = n
    return "\n".join(out), cut


def review(
    dec: Decompiled,
    *,
    package: str,
    components: list[str] | None = None,
    exported: list[str] | None = None,
) -> Review:
    """Choose the excerpts and collect the endpoints from a decompiled app.
    ``components`` are the class names its manifest declares; ``exported``
    those of them other apps can reach, which are read first."""
    settings = get_settings()
    out = Review()
    own = _own_prefixes(package, components or [])
    exported_paths = {name.replace(".", "/") + ".java" for name in (exported or [])}
    scored: list[tuple[int, str, str, list[str], list[int]]] = []
    files = own_files = scanned = 0
    for rel, path, size in _walk_sources(dec.sources) if dec.sources else ():
        files += 1
        # Everything that is not a known library is the app's own, wherever
        # it is: an obfuscator renames the app's packages (a2/b.java holds the
        # trust manager), jadx puts classes without one under defpackage/, and
        # a second module has a root of its own. The manifest's packages are
        # the app's even where they look like a library's.
        in_package = bool(own) and rel.startswith(own)
        if _is_library(rel) and not in_package:
            continue  # a library: neither reviewed nor searched for endpoints
        if size > MAX_SOURCE_BYTES or scanned > MAX_SCANNED_BYTES:
            continue
        text = _read(path)
        scanned += len(text)
        for m in _RETROFIT.finditer(text):
            out.endpoints.add_relative(m.group(2), m.group(1), rel)
        for m in _RETROFIT_HTTP.finditer(text):
            out.endpoints.add_relative(m.group(2), m.group(1).upper(), rel)
        for m in _URL.finditer(text):
            out.endpoints.add_url(m.group(0), rel)
        own_files += 1
        if "$$ExternalSyntheticLambda" in rel or rel.endswith(("/R.java", "/BuildConfig.java")):
            continue  # compiler-made: nothing a person wrote
        labels: list[str] = []
        hits: list[int] = []
        score = 0
        line_starts: list[int] | None = None
        for label, weight, pattern in _SIGNALS:
            # An import names a class; it is not code that uses it.
            found = [
                m.start()
                for m in pattern.finditer(text)
                if not text.startswith("import ", text.rfind("\n", 0, m.start()) + 1)
            ][:40]
            if not found:
                continue
            labels.append(label)
            score += weight + min(len(found), 5)
            if line_starts is None:
                line_starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
            hits.extend(bisect.bisect_right(line_starts, pos) - 1 for pos in found)
        if score and in_package:
            score += _OWN_PACKAGE_BONUS
        if rel in exported_paths:
            score += 6
            labels.insert(0, "exported component")
        if score:
            scored.append((score, rel, text, labels, sorted(set(hits))))

    scored.sort(key=lambda item: (-item[0], item[1]))
    masked = 0
    for score, rel, text, labels, hits in scored[: settings.apk_review_max_files]:
        body, cut = _excerpt(text, hits, settings.apk_review_file_chars)
        # Stored, and later shown to a model: no secret in it survives this.
        clean = redact(body, redact_pii=settings.ai_redact_pii)
        masked += sum(clean.hits.values())
        out.excerpts.append(
            {
                "path": rel,
                "tool": "jadx",
                "why": labels[:6],
                "score": score,
                "partial": cut,
                "text": clean.text,
            }
        )
    if dec.resources:
        for rel in _config_files(dec.resources):
            text = _read(os.path.join(dec.resources, rel), 200_000)
            body, cut = _excerpt(text, [], settings.apk_review_file_chars)
            clean = redact(body, redact_pii=settings.ai_redact_pii)
            masked += sum(clean.hits.values())
            out.excerpts.append(
                {
                    "path": rel,
                    "tool": "apktool",
                    "why": ["configuration"],
                    "score": 0,
                    "partial": cut,
                    "text": clean.text,
                }
            )
    out.stats = {
        "files": files,
        "own_files": own_files,
        "own_packages": [p.rstrip("/").replace("/", ".") for p in own],
        "candidates": len(scored),
        "excerpts": len(out.excerpts),
        "secrets_masked": masked,
        "seconds": dec.seconds,
    }
    return out


def _config_files(resources: str) -> list[str]:
    """The decoded files that say how the app is configured: its manifest, and
    the XML that sets network trust and what a file provider shares."""
    picked = ["AndroidManifest.xml"]
    xml = os.path.join(resources, "res", "xml")
    if os.path.isdir(xml):
        for name in sorted(os.listdir(xml))[:400]:
            lowered = name.lower()
            if name.endswith(".xml") and any(
                word in lowered for word in ("network", "security", "path", "provider", "backup")
            ):
                picked.append(f"res/xml/{name}")
    return [p for p in picked[:8] if os.path.isfile(os.path.join(resources, p))]
