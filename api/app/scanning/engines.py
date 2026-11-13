"""External engine adapters: Nuclei and ZAP.

Both are wrapped behind a common interface and are always invoked so that ALL
their traffic routes through the egress proxy (via HTTP(S)_PROXY / --proxy), so
the scope boundary applies to them exactly as it does to the built-in checks.
When a binary is not installed the adapter reports itself unavailable instead of
failing the scan — the baseline engine still runs.

Only non-destructive configurations are used: Nuclei runs with -etags intrusive
and dast disabled; ZAP runs its spider (GET only) and its passive scanner, and
no active-scan job.

Nuclei is also held to its HTTP templates (``-pt http``). Its other protocols —
dns, ssl, tcp, javascript, whois, websocket — open their own sockets and do not
go through an HTTP proxy, so a template of one of those types would reach the
network without passing the scope proxy at all.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

import yaml

from app import workdirs
from app.config import get_settings
from app.enums import Confidence, ScanEngine, Severity
from app.scanning import nuclei_screen, zap
from app.scanning import settings as scan_settings
from app.scanning.normalize import RawFinding, canonical_cves
from app.scanning.settings import format_duration

DEFAULT_NUCLEI_RATE_LIMIT = 20

# Characters that end a line, or that no URL holds: in a file of targets, one
# address with any of them would read as more than one.
_UNSAFE_IN_A_LIST = re.compile(r"[\x00-\x20\x7f\x85\u2028\u2029]")

_NUCLEI_SEVERITY = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "unknown": Severity.INFO,
}


@dataclass
class EngineResult:
    engine: ScanEngine
    available: bool
    findings: list[RawFinding]
    detail: str = ""
    requests: int | None = None  # as the engine itself counted them, when it reports that
    # The run was stopped at its time limit. What it found by then is kept, so
    # this is a partial result rather than a failed engine.
    timed_out: bool = False
    # What the run left out on purpose (templates the scope proxy cannot hold),
    # in a sentence, and the ids of those templates. Kept apart from ``detail``:
    # a run that did everything it was allowed to has not been cut short.
    held_back: str = ""
    held_back_templates: tuple[str, ...] = ()


class Engine:
    engine: ScanEngine
    binary: str

    def is_available(self) -> bool:
        return shutil.which(self.binary) is not None

    def run(
        self,
        base_url: str,
        proxy_url: str,
        *,
        templates_dir: str | None = None,
        timeout: int | None = None,
        halt_check: Callable[[], bool] | None = None,
        on_progress: Callable[[dict], None] | None = None,
        auth_headers: dict[str, str] | None = None,
        rate_limit: int | None = None,
        urls: list[str] | None = None,
        excluded_paths: tuple[str, ...] = (),
        user_agent: str | None = None,
    ) -> EngineResult:
        """``urls`` are further addresses on the same target to test beside
        ``base_url``: the approved functions a scan is scoped to (which is how
        the endpoints an app names reach the engines — see app/apk/endpoints.py)."""
        raise NotImplementedError


def _as_list(value) -> list[str]:
    """Template fields that may be a list, a string, or a comma/newline-separated string."""
    if not value:
        return []
    items = value if isinstance(value, list) else re.split(r"[,\n]", str(value))
    return [str(v).strip() for v in items if str(v).strip()]


class NucleiEngine(Engine):
    engine = ScanEngine.NUCLEI
    binary = "nuclei"

    def command(
        self,
        base_url: str,
        proxy_url: str,
        templates_dir: str,
        auth_headers: dict[str, str] | None = None,
        rate_limit: int | None = None,
        targets_file: str | None = None,
    ) -> list[str]:
        """``templates_dir``: a directory, or — as ``run`` passes it — a file
        listing the screened templates, one path a line (nuclei_screen.py)."""
        # Authenticated scan: present the session on every template request so
        # Nuclei reaches the target's authenticated surface too.
        header_args: list[str] = []
        for name, value in (auth_headers or {}).items():
            header_args += ["-H", f"{name}: {value}"]
        return [
            self.binary,
            # One address, or a file of them (the base URL and the approved
            # function paths). Flag checked against `nuclei -h` (v3.3.5):
            # "-l, -list string  path to file containing a list of target URLs".
            *(["-l", targets_file] if targets_file else ["-u", base_url]),
            "-jsonl",
            "-silent",
            "-proxy",
            proxy_url,  # all traffic through the scope proxy
            *header_args,
            "-templates",
            templates_dir,  # operator-imported templates; never fetched at runtime
            "-disable-update-check",  # air-gapped: never phone home for template updates
            "-no-interactsh",  # no external OOB server; stays within the scope proxy
            # HTTP templates only: the scope proxy is an HTTP proxy, and the
            # other protocol types (dns, ssl, tcp, javascript, whois, websocket,
            # headless, code, file) make connections that never pass through it.
            # Flag checked against `nuclei -h` (v3.3.5): "-pt, -type value[]
            # templates to run based on protocol type". The flag alone is not
            # enough — a template with an http block and a tcp block counts as
            # http and runs both — so ``run`` hands over only templates that
            # nuclei_screen.py found to have no other protocol block.
            "-pt",
            "http",
            "-etags",
            "intrusive,dos,fuzz",  # non-destructive only
            "-dast=false",
            "-rate-limit",
            str(rate_limit or DEFAULT_NUCLEI_RATE_LIMIT),  # Scan configuration → Engine settings
            "-timeout",
            "8",
            "-severity",
            "info,low,medium,high,critical",
            # Periodic JSON stats lines: the request and template counts for coverage.
            "-stats",
            "-stats-json",
            "-stats-interval",
            "5",
        ]

    @staticmethod
    def parse_stats(output: str) -> dict[str, int]:
        """The last stats line Nuclei printed (values arrive as strings), or {}."""
        for line in reversed(output.splitlines()):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict) and "requests" in item and "templates" in item:
                out: dict[str, int] = {}
                for key in ("requests", "total", "percent", "templates", "matched", "errors"):
                    with contextlib.suppress(ValueError):
                        out[key] = int(str(item.get(key, "")).strip())
                return out
        return {}

    def parse(self, stdout: str) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict) or not ("info" in item or "template-id" in item):
                continue  # a stats line, not a result
            info = item.get("info", {})
            classification = info.get("classification") or {}
            cwe_ids = classification.get("cwe-id") or []
            cwe = (cwe_ids[0] if cwe_ids else "CWE-0").upper().replace("CWE-", "CWE-")
            cvss = classification.get("cvss-metrics", "") or ""
            findings.append(
                RawFinding(
                    title=info.get("name", item.get("template-id", "Nuclei finding")),
                    description=info.get("description", "") or info.get("template-id", ""),
                    severity=_NUCLEI_SEVERITY.get(
                        str(info.get("severity", "info")).lower(), Severity.INFO
                    ),
                    confidence=Confidence.MEDIUM,
                    cwe=cwe,
                    owasp_category="",
                    cvss_vector=cvss,
                    endpoint=_path_of(item.get("matched-at", base_url_fallback(item))),
                    # The template (and matcher) is what tells two results at the
                    # same URL apart. Most templates carry no CWE, so without it
                    # every such result would share one fingerprint and all but
                    # the first would be dropped as duplicates.
                    param=_template_key(item),
                    evidence=str(item.get("extracted-results") or item.get("matched-at", ""))[
                        :1000
                    ],
                    engine=ScanEngine.NUCLEI,
                    # A list in templates; a comma-separated string in older ones.
                    cve=canonical_cves(classification.get("cve-id")),
                    remediation=str(info.get("remediation") or ""),
                    references=_as_list(info.get("reference")),
                )
            )
        return findings

    def run(
        self,
        base_url: str,
        proxy_url: str,
        *,
        templates_dir: str | None = None,
        timeout: int | None = None,
        halt_check: Callable[[], bool] | None = None,
        on_progress: Callable[[dict], None] | None = None,
        auth_headers: dict[str, str] | None = None,
        rate_limit: int | None = None,
        urls: list[str] | None = None,
        excluded_paths: tuple[str, ...] = (),
        user_agent: str | None = None,
    ) -> EngineResult:
        if not self.is_available():
            return EngineResult(self.engine, False, [], "nuclei is not installed on this host")
        if not templates_dir:
            return EngineResult(
                self.engine,
                False,
                [],
                "no Nuclei templates available — import a nuclei_templates bundle "
                "or set RS_NUCLEI_TEMPLATES_DIR",
            )
        # Scan configuration → Engine settings, frozen into the plan.
        limit = timeout or scan_settings.DEFAULTS.nuclei_timeout_seconds
        with tempfile.TemporaryDirectory(prefix=workdirs.prefix("nuclei")) as home:
            # The runtime user is a --system account without a home directory, and
            # Nuclei exits at startup when it can't write its config under $HOME.
            env = {
                **os.environ,
                "HOME": home,
                "XDG_CONFIG_HOME": os.path.join(home, ".config"),
                "XDG_CACHE_HOME": os.path.join(home, ".cache"),
            }
            screened = nuclei_screen.screen(templates_dir)
            held = {
                "held_back": screened.note(),
                "held_back_templates": tuple(sorted(screened.held_ids)),
            }
            if not screened.allowed:
                return EngineResult(
                    self.engine,
                    True,
                    [],
                    "not run — no template in the library is an HTTP-only template",
                    **held,
                )
            # Only the screened templates, by path: Nuclei reads a file given
            # to -templates as a list of them.
            templates_list = os.path.join(home, "templates.txt")
            with open(templates_list, "w", encoding="utf-8") as fh:
                fh.write("\n".join(screened.allowed) + "\n")
            targets_file = None
            # One address a line: an address that could start a line of its own
            # would be a second target, and not one the plan named.
            extra = [
                u
                for u in dict.fromkeys(urls or [])
                if u != base_url and not _UNSAFE_IN_A_LIST.search(u)
            ]
            if extra:
                targets_file = os.path.join(home, "targets.txt")
                with open(targets_file, "w", encoding="utf-8") as fh:
                    fh.write("\n".join([base_url, *extra]) + "\n")
            try:
                proc = subprocess.Popen(  # noqa: S603  (fixed argv, no shell)
                    self.command(
                        base_url, proxy_url, templates_list, auth_headers, rate_limit, targets_file
                    ),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    # What Nuclei prints holds what the target sent. One byte
                    # that is not UTF-8 must not end the reader: the process
                    # then blocks on a full pipe until its time limit, and
                    # every result it had printed is lost.
                    errors="replace",
                    env=env,
                )
            except OSError as e:
                return EngineResult(self.engine, True, [], f"nuclei failed to start: {e}", **held)

            def on_line(line: str) -> None:
                if on_progress is not None and (stats := self.parse_stats(line)):
                    on_progress(stats)

            stdout, stderr, stopped = _wait(proc, limit, halt_check, on_line)

        findings = self.parse(stdout)
        stats = self.parse_stats(stdout + "\n" + stderr)
        if stopped == "halted":
            detail = "stopped by the kill switch"
        elif stopped == "timeout":
            detail = (
                f"stopped at its {format_duration(limit)} time limit{_progress(stats)} — "
                f"what it found is kept;{_full_run_estimate(stats, limit)}"
                f"{_full_run_advice(stats, limit, rate_limit or DEFAULT_NUCLEI_RATE_LIMIT)}"
            )
        elif proc.returncode:
            detail = f"nuclei exited with code {proc.returncode}: {_error_line(stderr)}"
        elif "templates" in stats:
            detail = f"{stats['templates']} templates run" + (
                f" against {len(extra) + 1} addresses" if extra else ""
            )
        else:
            detail = ""
        return EngineResult(
            self.engine, True, findings, detail, stats.get("requests"), stopped == "timeout", **held
        )


def _progress(stats: dict[str, int]) -> str:
    """How far a run that was cut short had got, from Nuclei's last stats line."""
    percent = stats.get("percent")
    if percent is None or not 0 <= percent < 100:
        return ""
    return f", {percent}% through its requests"


def _full_run_estimate(stats: dict[str, int], limit: float) -> str:
    """How long the whole run would take at the pace it kept, from the requests
    Nuclei had sent out of its total when it was stopped. "" when it never said."""
    sent, total = stats.get("requests", 0), stats.get("total", 0)
    if sent <= 0 or total <= sent:
        return ""
    return f" at this pace a full run needs about {format_duration(limit * total / sent)};"


def _full_run_advice(stats: dict[str, int], limit: float, rate: int) -> str:
    """What to change for a full run. A run that kept well below its rate was
    held back by something else — a slow target, timeouts, the network — and a
    higher rate would not make it any faster; only a longer time limit would."""
    sent = stats.get("requests", 0)
    if sent > 0 and limit > 0 and sent / limit < rate / 2:
        return (
            f" it averaged {sent / limit:.1f} of the {rate} requests/second it may send, so "
            "the target or the network set its pace, not its rate: raise the Nuclei time "
            "limit in Scan configuration for a full run"
        )
    return " raise the Nuclei time limit or the Nuclei rate in Scan configuration for a full run"


def _signal(proc: subprocess.Popen, sig: int, group: bool) -> None:
    """Send ``sig`` to a process — or, for one started in its own session, to
    everything it started as well."""
    if group:
        with contextlib.suppress(AttributeError, ProcessLookupError, PermissionError):
            os.killpg(proc.pid, sig)
            return
    if sig == signal.SIGKILL:
        proc.kill()
    else:
        proc.terminate()


def _wait(
    proc: subprocess.Popen,
    limit: float,
    halt_check: Callable[[], bool] | None,
    on_stderr_line: Callable[[str], None] | None = None,
    *,
    group: bool = False,
) -> tuple[str, str, str]:
    """Collect a process's output as it is written (stderr lines go to
    ``on_stderr_line`` live), stopping it early on the kill switch or the time
    limit. ``group`` stops its whole process group: a launcher script and the
    program it started. Returns (stdout, stderr, "" | "halted" | "timeout")."""
    out: list[str] = []
    err: list[str] = []

    def pump(stream, sink: list[str], each: Callable[[str], None] | None) -> None:
        for line in stream:
            sink.append(line)
            if each is not None:
                each(line)

    readers = [
        threading.Thread(target=pump, args=(proc.stdout, out, None), daemon=True),
        threading.Thread(target=pump, args=(proc.stderr, err, on_stderr_line), daemon=True),
    ]
    for t in readers:
        t.start()
    deadline = time.monotonic() + limit
    reason = ""
    while proc.poll() is None:
        if halt_check is not None and halt_check():
            reason = "halted"
        elif time.monotonic() >= deadline:
            reason = "timeout"
        if reason:
            _signal(proc, signal.SIGTERM, group)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _signal(proc, signal.SIGKILL, group)
                proc.wait()
            break
        time.sleep(0.5)
    for t in readers:
        t.join(timeout=5)
    return "".join(out), "".join(err), reason


_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _error_line(stderr: str) -> str:
    """The line likeliest to say why a run failed: the last [FTL]/[ERR] line, else the last."""
    lines = [_ANSI.sub("", ln).strip() for ln in stderr.splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith("{")]
    for ln in reversed(lines):
        if "[FTL]" in ln or "[ERR]" in ln:
            return ln[:300]
    return lines[-1][:300] if lines else "no error output"


class ZapEngine(Engine):
    """ZAP's passive scan: one headless ZAP per scan, which runs a plan
    (app/scanning/zap.py) and exits. Nothing of it is left running."""

    engine = ScanEngine.ZAP
    binary = "zap.sh"

    def is_available(self) -> bool:
        return shutil.which(get_settings().zap_path) is not None

    def command(
        self,
        proxy_url: str,
        home: str,
        plan: str,
        *,
        port: int,
        user_agent: str | None = None,
        rate_limit: int | None = None,
    ) -> list[str]:
        return [
            get_settings().zap_path,
            "-cmd",  # run the plan and exit: no desktop, no daemon
            # No unsolicited request: no check for updates, no telemetry, no news.
            "-silent",
            "-dir",
            home,  # a fresh home per run: no settings or session of an earlier scan
            *zap.config_args(proxy_url, port=port, user_agent=user_agent, rate_limit=rate_limit),
            "-autorun",
            plan,
        ]

    def run(
        self,
        base_url: str,
        proxy_url: str,
        *,
        templates_dir: str | None = None,
        timeout: int | None = None,
        halt_check: Callable[[], bool] | None = None,
        on_progress: Callable[[dict], None] | None = None,
        auth_headers: dict[str, str] | None = None,
        rate_limit: int | None = None,
        urls: list[str] | None = None,
        excluded_paths: tuple[str, ...] = (),
        user_agent: str | None = None,
    ) -> EngineResult:
        if not self.is_available():
            return EngineResult(
                self.engine, False, [], "ZAP (zap.sh) is not installed on this host"
            )
        settings = get_settings()
        # Scan configuration → Engine settings, frozen into the plan.
        limit = timeout or scan_settings.DEFAULTS.zap_timeout_seconds
        scoped = [u for u in dict.fromkeys(urls or []) if u != base_url]
        with tempfile.TemporaryDirectory(prefix=workdirs.prefix("zap")) as work:
            home = os.path.join(work, "home")
            tmp = os.path.join(work, "tmp")
            os.makedirs(home)
            os.makedirs(tmp)
            plan_path = os.path.join(work, "plan.yaml")
            # The plan holds the session of an authenticated scan: the directory
            # is this user's alone, and is removed with the run.
            with open(plan_path, "w", encoding="utf-8") as fh:
                yaml.safe_dump(
                    zap.build_plan(
                        base_url,
                        report_dir=work,
                        limit=limit,
                        urls=urls,
                        auth_headers=auth_headers,
                        excluded_paths=excluded_paths,
                        user_agent=user_agent,
                    ),
                    fh,
                    sort_keys=False,
                )
            # ZAP reads what the target sends: it gets none of this process's
            # environment (the database address, the secret key) but a PATH.
            # A JVM takes its home from the passwd entry, not $HOME, and the
            # image's service user has none — so it is told (see app/apk/
            # decompile.py). _JAVA_OPTIONS also caps the heap, over zap.sh's
            # own choice of a quarter of the machine's memory.
            java_options = f"-Xmx{settings.zap_memory_mb}m"
            if not any(ch.isspace() for ch in work):
                java_options += f" -Duser.home={home} -Djava.io.tmpdir={tmp}"
            env = {
                "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                "HOME": home,
                "LANG": "C.UTF-8",
                "TMPDIR": tmp,
                "_JAVA_OPTIONS": java_options,
            }
            if os.environ.get("JAVA_HOME"):
                env["JAVA_HOME"] = os.environ["JAVA_HOME"]
            try:
                proc = subprocess.Popen(  # noqa: S603  (fixed argv, no shell)
                    self.command(
                        proxy_url,
                        home,
                        plan_path,
                        port=zap.free_port(),
                        user_agent=user_agent,
                        rate_limit=rate_limit,
                    ),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    errors="replace",
                    env=env,
                    cwd=work,
                    # zap.sh starts the JVM: stopping the run stops both.
                    start_new_session=True,
                )
            except OSError as e:
                return EngineResult(self.engine, True, [], f"zap failed to start: {e}")
            stdout, stderr, stopped = _wait(proc, limit, halt_check, group=True)
            report = _read_text(os.path.join(work, f"{zap.REPORT_NAME}.json"))

        findings = zap.parse_report(report) if report else []
        output = stdout + "\n" + stderr
        if stopped == "halted":
            detail = "stopped by the kill switch"
        elif stopped == "timeout":
            detail = (
                f"stopped at its {format_duration(limit)} time limit before it wrote its "
                "report — raise the ZAP time limit in Scan configuration"
            )
        elif report is None:
            detail = f"zap exited with code {proc.returncode}: {zap.error_line(output)}"
        elif proc.returncode == 1:
            # The plan reported an error, and still wrote a report.
            detail = f"zap exited with code 1: {zap.error_line(output)} — what it reported is kept"
        elif scoped:
            detail = f"{len(scoped) + 1} addresses requested and read"
        else:
            found = zap.urls_found(output)
            detail = "" if found is None else f"the spider found {found} URLs"
        return EngineResult(self.engine, True, findings, detail, None, stopped == "timeout")


def _read_text(path: str) -> str | None:
    """A file an engine was to write, or None when it did not."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _template_key(item: dict) -> str:
    """``template-id`` or ``template-id:matcher`` — a Nuclei result's identity."""
    template = str(item.get("template-id") or item.get("templateID") or "").strip()
    matcher = str(item.get("matcher-name") or item.get("extractor-name") or "").strip()
    key = f"{template}:{matcher}" if template and matcher else template
    return key[:200]  # Finding.param column width


def _path_of(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        p = urlsplit(url)
        return (p.path or "/") + (f"?{p.query}" if p.query else "")
    except ValueError:
        return url


def base_url_fallback(item: dict) -> str:
    return item.get("host", "") or item.get("matched-at", "")


ENGINES: dict[ScanEngine, Engine] = {
    ScanEngine.NUCLEI: NucleiEngine(),
    ScanEngine.ZAP: ZapEngine(),
}


def zap_available() -> bool:
    """Whether a plan can include ZAP: it needs nothing but its program."""
    return ENGINES[ScanEngine.ZAP].is_available()
