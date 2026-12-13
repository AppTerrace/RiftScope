"""External engine adapters: Nuclei and ZAP.

Both are wrapped behind a common interface and are always invoked so that ALL
their traffic routes through the egress proxy (via HTTP(S)_PROXY / --proxy), so
the scope boundary applies to them exactly as it does to the built-in checks.
When a binary is not installed the adapter reports itself unavailable instead of
failing the scan — the baseline engine still runs.

Non-destructive configurations are the default: Nuclei runs with dast disabled
and without the templates tagged dos or fuzz, and — unless the scan carries
the destructive authorization — without those tagged intrusive and with only
the templates whose requests are GET, HEAD or OPTIONS; ZAP runs its spider
(GET only) and its passive scanner, and no active-scan job.

Nuclei is also held to its HTTP templates (``-pt http``). Its other protocols —
dns, ssl, tcp, javascript, whois, websocket — open their own sockets and do not
go through an HTTP proxy, so a template of one of those types would reach the
network without passing the scope proxy at all.
"""

from __future__ import annotations

import contextlib
import json
import logging
import math
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import yaml

from app import workdirs
from app.config import get_settings
from app.enums import Confidence, ScanEngine, Severity
from app.scanning import engine_contract, engine_hold, nuclei_screen, zap, zap_rules
from app.scanning import settings as scan_settings
from app.scanning.normalize import RawFinding, canonical_cves
from app.scanning.policy import scope_ports
from app.scanning.settings import format_duration

log = logging.getLogger("riftscope.engines")

DEFAULT_NUCLEI_RATE_LIMIT = 20
# What one run may hand back. A target that matches everything, or a template
# that extracts a page, must not be able to fill this process's memory.
MAX_NUCLEI_FINDINGS = 5000
# One line of an engine's output. Nuclei is asked to leave the request and the
# response out of its results; a line longer than this is not a result this
# reads, and its tail is not kept.
MAX_OUTPUT_LINE = 4 * 1024 * 1024
# How much of what an engine wrote beside its results is kept: enough to say
# why it failed.
KEPT_OUTPUT_LINES = 400
# A retest of one finding asks Nuclei for the request and the response too
# (``raw``): a line may then hold a whole page, and so may be this long. How
# much of each is kept, and of how many results.
MAX_RAW_OUTPUT_LINE = 32 * 1024 * 1024
MAX_KEPT_REQUEST = 4000
MAX_KEPT_RESPONSE = 16_000
MAX_EXCHANGES = 40

# Characters that end a line, or that no URL holds: in a file of targets, one
# address with any of them would read as more than one.
_UNSAFE_IN_A_LIST = re.compile(r"[\x00-\x20\x7f\x85\u2028\u2029]")
# The same for a header written to a file of them, a line each. A tab is
# allowed inside a value.
_UNSAFE_IN_A_HEADER = re.compile(r"[\x00-\x08\x0a-\x1f\x7f\x85\u2028\u2029]")

_NUCLEI_SEVERITY = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "unknown": Severity.INFO,
}


@dataclass(frozen=True)
class Exchange:
    """One result of a run that kept what was sent and answered (``raw``): the
    request Nuclei made for a template and what came back, each cut to a
    length that can be kept. ``matched`` is the template's own verdict; where
    it did not match, this is the last request it made at that address."""

    template: str  # ``template-id`` or ``template-id:matcher``, as a finding's param
    matched: bool
    matched_at: str = ""
    request: str = ""
    response: str = ""

    @property
    def status(self) -> int | None:
        """The status the response begins with, or None when there is none to
        read (no response was kept, or it is not one of HTTP's)."""
        found = _STATUS_LINE.match(self.response)
        return int(found.group(1)) if found else None


_STATUS_LINE = re.compile(r"HTTP/\d(?:\.\d)? (\d{3})\b")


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
    # How many of its requests failed, as the engine itself counted them.
    errors: int | None = None
    # The ids of the templates that were allowed to run. A finding of a
    # template that is not among them was not looked for by this run
    # (absent_template_ids). Not for the stored coverage: a library holds
    # thousands.
    template_ids: tuple[str, ...] = ()
    # How many templates the engine was handed.
    templates: int | None = None
    # Why a run that ended by itself still did not look at, or report,
    # everything it was to ("" = no sign of that).
    incomplete: str = ""
    # With ``raw``: what was sent and answered, for each result Nuclei printed
    # — the templates that matched, and those that did not.
    exchanges: tuple[Exchange, ...] = ()
    # What the engine noted that is no finding (ZAP's informational alerts),
    # each kind once with how many places: kept with the run's coverage.
    noted: tuple[str, ...] = ()
    # The engine was started in a network of its own, whose only way out was
    # the scope proxy (app/scanning/engine_hold.py). False: it was told to
    # use the proxy and not made to.
    confined: bool = False


class Addresses(list[str]):
    """Addresses for an engine, and how many more there were than it is given."""

    cut: int = 0


def absent_template_ids(finding_params: Iterable[str], template_ids: Iterable[str]) -> list[str]:
    """The templates behind a target's existing Nuclei findings that were not
    among those a run was allowed to use.

    ``finding_params`` are the ``param`` of those findings — ``template-id`` or
    ``template-id:matcher`` (_template_key) — and ``template_ids`` the run's
    :attr:`EngineResult.template_ids`. A template taken out of the library,
    held back by the screen or below the scan's severity is not in the run's
    set: its silence says nothing about what it reported before."""
    ran = set(template_ids)
    absent: set[str] = set()
    for param in finding_params:
        template = str(param or "").split(":", 1)[0].strip()
        if template and template not in ran:
            absent.add(template)
    return sorted(absent)


def coverage_gap(entry: dict) -> str:
    """Why an engine that ran to its end still saw little or nothing of the
    target, going by the counts in its coverage entry ("" = no sign of that).

    Requests that failed, or that the scope proxy refused or could not
    deliver, looked at nothing. When they are half of what the engine sent or
    more, "nothing found" is not a finding of the run — and neither is it when
    templates were to run and no request went out at all."""
    requests = entry.get("requests")
    if not isinstance(requests, int):
        requests = None
    templates = entry.get("templates") or 0
    if requests == 0 and templates:
        return f"it sent no request, though {templates} template(s) were to run"
    # An engine that does not count its requests: what it asked the proxy for.
    asked = requests or int(entry.get("proxied") or 0)
    if asked <= 0:
        return ""
    errors = int(entry.get("errors") or 0)
    undelivered = int(entry.get("refused") or 0) + int(entry.get("unreachable") or 0)
    if errors and errors * 2 >= asked:
        return f"{errors} of its {asked} requests failed"
    if undelivered and undelivered * 2 >= asked:
        return f"the scope proxy refused or could not deliver {undelivered} of its {asked} requests"
    return ""


def child_environment(home: str, tmp: str) -> dict[str, str]:
    """The environment an engine is started with: a PATH, a home and a
    temporary directory of its own, and nothing else of this process's — an
    engine reads what the target sends, and this process's environment holds
    the database address and the secret key."""
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": home,
        "XDG_CONFIG_HOME": os.path.join(home, ".config"),
        "XDG_CACHE_HOME": os.path.join(home, ".cache"),
        "LANG": "C.UTF-8",
        "TMPDIR": tmp,
    }


class Engine:
    """An engine adapter, written to the adapter contract
    (app/scanning/engine_contract.py; docs/plugin-contract.md, part 2): what
    ``run`` is given, what it hands back, and what stays in core whatever it
    does."""

    engine: ScanEngine
    binary: str
    # The version of the contract this adapter is written to.
    contract = engine_contract.CONTRACT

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
        allow_unsafe_methods: bool = False,
        request_timeout: float | None = None,
        severity_floor: Severity | None = None,
    ) -> EngineResult:
        """``urls`` are further addresses on the same target to test beside
        ``base_url``: the approved functions a scan is scoped to (which is how
        the endpoints an app names reach the engines — see app/apk/endpoints.py).

        ``allow_unsafe_methods`` is the scan's two-key destructive
        authorization; ``request_timeout`` and ``severity_floor`` are the
        plan's (None = the built-in timeout, every severity)."""
        raise NotImplementedError


def _as_list(value) -> list[str]:
    """Template fields that may be a list, a string, or a comma/newline-separated string."""
    if not value:
        return []
    items = value if isinstance(value, list) else re.split(r"[,\n]", str(value))
    return [str(v).strip() for v in items if str(v).strip()]


_SEVERITY_ORDER = (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)


def severities_from(floor: Severity | None) -> tuple[str, ...] | None:
    """The severities a scan with this floor reports, as Nuclei names them —
    or None when it reports all of them, a template that names none included."""
    if floor is None or floor == Severity.INFO:
        return None
    return tuple(s.value for s in _SEVERITY_ORDER[_SEVERITY_ORDER.index(floor) :])


class _NucleiOutput:
    """What Nuclei prints, read a line at a time as it arrives: results become
    findings, stats lines the run's counters, and nothing else is kept."""

    def __init__(self, on_progress: Callable[[dict], None] | None, raw: bool = False) -> None:
        self.findings: list[RawFinding] = []
        # With ``raw``: the request and response of each result, matched or not.
        self.exchanges: list[Exchange] = []
        self._raw = raw
        self.stats: dict[str, int] = {}
        self.dropped = 0  # results past MAX_NUCLEI_FINDINGS
        self.unread = 0  # result lines that could not be read
        self._on_progress = on_progress

    def line(self, line: str) -> None:
        line = line.strip()
        if not line.startswith("{"):
            return
        try:
            item = json.loads(line)
        except ValueError:
            self.unread += 1  # cut off at MAX_OUTPUT_LINE, or not JSON at all
            return
        if not isinstance(item, dict):
            return
        if stats := _stats_of(item):
            self.stats = stats
            if self._on_progress is not None:
                self._on_progress(stats)
        elif "info" in item or "template-id" in item:
            # Asked to (-matcher-status), Nuclei also prints a result for a
            # template that did not match. That is not a finding.
            missed = item.get("matcher-status") is False
            if self._raw and len(self.exchanges) < MAX_EXCHANGES:
                self.exchanges.append(_exchange_of(item, matched=not missed))
            if missed:
                return
            if len(self.findings) >= MAX_NUCLEI_FINDINGS:
                self.dropped += 1
                return
            # One result of a shape nobody expected must not cost the run its
            # other results.
            try:
                self.findings.append(_finding_of(item))
            except Exception:
                log.exception("a Nuclei result could not be read")
                self.unread += 1

    def gaps(self) -> list[str]:
        out: list[str] = []
        if self.dropped:
            out.append(
                f"it reported {self.dropped + MAX_NUCLEI_FINDINGS:,} results, of which the "
                f"first {MAX_NUCLEI_FINDINGS:,} are kept"
            )
        if self.unread:
            out.append(f"{self.unread} of its result lines could not be read")
        return out


def _stats_of(item: dict) -> dict[str, int]:
    """A stats line's counters (they arrive as strings), or {} for another line."""
    if "requests" not in item or "templates" not in item or "info" in item:
        return {}
    out: dict[str, int] = {}
    for key in ("requests", "total", "percent", "templates", "matched", "errors"):
        with contextlib.suppress(ValueError):
            out[key] = int(str(item.get(key, "")).strip())
    return out


def _exchange_of(item: dict, *, matched: bool) -> Exchange:
    def kept(value: Any, most: int) -> str:
        text = value if isinstance(value, str) else ""
        return text if len(text) <= most else text[:most] + "\n…[cut]"

    return Exchange(
        template=_template_key(item),
        matched=matched,
        matched_at=_text(item.get("matched-at")),
        request=kept(item.get("request"), MAX_KEPT_REQUEST),
        response=kept(item.get("response"), MAX_KEPT_RESPONSE),
    )


_CWE = re.compile(r"CWE-?(\d+)", re.IGNORECASE)


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _finding_of(item: dict) -> RawFinding:
    """One Nuclei result as a finding. Every field is read for what it is: a
    template is somebody's YAML, and what should be a mapping, a list or a
    string is now and then something else."""
    info = item.get("info")
    if not isinstance(info, dict):
        info = {}
    classification = info.get("classification")
    if not isinstance(classification, dict):
        classification = {}
    template = _text(item.get("template-id")) or _text(item.get("templateID"))
    # A list in templates; a string — one id, or several with commas — in others.
    cwe = _CWE.search(" ".join(_as_list(classification.get("cwe-id"))))
    vector = _text(classification.get("cvss-metrics"))
    matched = _text(item.get("matched-at")) or _text(item.get("url")) or _text(item.get("host"))
    matcher = _text(item.get("matcher-name")) or _text(item.get("extractor-name"))
    extracted = item.get("extracted-results")
    evidence: list[str] = []
    if matched:
        # The whole address, query and all: the finding's endpoint is its path.
        evidence.append(f"Matched at {matched}")
    if matcher:
        evidence.append(f"Matcher: {matcher}")
    if isinstance(extracted, list) and extracted:
        evidence.append("Extracted: " + "; ".join(str(v) for v in extracted))
    if not vector and (score := _cvss_score(classification.get("cvss-score"))):
        evidence.append(f"CVSS score {score:g}, as the template gives it (it names no vector)")
    return RawFinding(
        title=_text(info.get("name")) or template or "Nuclei finding",
        description=_text(info.get("description"))
        or (
            f"The Nuclei template {template} matched." if template else "A Nuclei template matched."
        ),
        severity=_NUCLEI_SEVERITY.get(_text(info.get("severity")).lower(), Severity.INFO),
        confidence=Confidence.MEDIUM,
        cwe=f"CWE-{int(cwe.group(1))}" if cwe else "CWE-0",
        owasp_category="",
        cvss_vector=vector,
        endpoint=_path_of(matched),
        # The template (and matcher) is what tells two results at the
        # same URL apart. Most templates carry no CWE, so without it
        # every such result would share one fingerprint and all but
        # the first would be dropped as duplicates.
        param=_template_key(item),
        evidence="\n".join(evidence)[:1000],
        engine=ScanEngine.NUCLEI,
        # A list in templates; a comma-separated string in older ones.
        cve=canonical_cves(classification.get("cve-id")),
        remediation=_text(info.get("remediation")),
        references=_as_list(info.get("reference")),
        check="nuclei.template",
    )


def _cvss_score(value: Any) -> float:
    """A template's ``cvss-score`` when it is one (0–10], else 0."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return 0.0
    return score if 0 < score <= 10 else 0.0


class NucleiEngine(Engine):
    engine = ScanEngine.NUCLEI
    binary = "nuclei"

    def command(
        self,
        base_url: str,
        proxy_url: str,
        templates_dir: str,
        headers_file: str | None = None,
        rate_limit: int | None = None,
        targets_file: str | None = None,
        *,
        request_timeout: float | None = None,
        severities: tuple[str, ...] | None = None,
        allow_intrusive: bool = False,
        raw: bool = False,
    ) -> list[str]:
        """``templates_dir``: a directory — as ``run`` passes it, the run's own
        copy of the screened templates (nuclei_screen.py). ``allow_intrusive``
        is the scan's two-key destructive authorization: only then are the
        templates tagged intrusive not excluded. ``raw`` is a retest's: the
        request and the response stay in each result, and a template that did
        not match is reported as well.

        Every flag here was run against Nuclei 3.11.1, the version the images
        pin, and does what its comment says. The CI smoke (.github/smoke-nuclei)
        runs the real one with exactly this command and fails if a later
        version refuses one."""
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
            # The session of an authenticated scan, the target's extra headers
            # and the plan's User-Agent, in a file only this user can read: on
            # the command line they would be in the process list for as long
            # as the run lasts. `nuclei -h`: "-H, -header string[]  custom
            # header/cookie to include in all http request in header:value
            # format (cli, file)". A line of the file is one header, sent as
            # it is written: commas and quotes in a value arrive untouched.
            # Without a User-Agent of its own Nuclei sends a random browser's
            # with every request.
            *(["-H", headers_file] if headers_file else []),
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
            # dos and fuzz on every scan; intrusive unless the scan carries
            # the destructive authorization. The screen held the same ones back.
            "-etags",
            ",".join(nuclei_screen.excluded_tags(allow_intrusive)),
            "-dast=false",
            "-rate-limit",
            str(rate_limit or DEFAULT_NUCLEI_RATE_LIMIT),  # Scan configuration → Engine settings
            # The plan's request timeout, in whole seconds as Nuclei takes it.
            "-timeout",
            str(
                max(1, math.ceil(request_timeout or scan_settings.DEFAULTS.request_timeout_seconds))
            ),
            # Only what the scan's profile reports. With no floor the flag is
            # left out, so that a template that names no severity runs too.
            *(["-severity", ",".join(severities)] if severities else []),
            # A result line without the request, the response and the template
            # itself: they are not read here, they hold the session, and a
            # response can be megabytes. `nuclei -h`: "-or, -omit-raw  omit
            # request/response pairs in the JSON, JSONL, Markdown, and PDF
            # outputs (for findings only)", "-ot, -omit-template  omit encoded
            # template in the JSON, JSONL output". (A line still carries a
            # ``curl-command`` with the headers; it is not read either.)
            # A retest of one finding keeps them (``raw``): they are what shows
            # a person that the finding is there, or what was answered instead.
            # And it asks for a result where the template did not match too —
            # `nuclei -h`: "-ms, -matcher-status  display match failure
            # status" — which is how it learns what the target answered (seen
            # with 3.11.1: one line for the template and address, with the
            # last request made, ``"matcher-status": false`` and no
            # ``matched-at``).
            *(["-matcher-status"] if raw else ["-omit-raw"]),
            "-omit-template",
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
            if isinstance(item, dict) and (stats := _stats_of(item)):
                return stats
        return {}

    def parse(self, stdout: str) -> list[RawFinding]:
        """The findings in what Nuclei printed, one result a line."""
        output = _NucleiOutput(None)
        for line in stdout.splitlines():
            output.line(line)
        return output.findings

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
        allow_unsafe_methods: bool = False,
        request_timeout: float | None = None,
        severity_floor: Severity | None = None,
        raw: bool = False,
    ) -> EngineResult:
        """``raw`` keeps what was sent and answered for each result
        (:attr:`EngineResult.exchanges`), matched or not: a retest's, for a
        library of one template — never a scan's, whose results would each
        carry a page."""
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
        severities = severities_from(severity_floor)
        # The run's own directory, this user's alone (0700) and removed with
        # the run: Nuclei's home (the runtime user is a --system account
        # without one, and Nuclei exits at startup when it can't write its
        # config under $HOME), its templates, its targets and its headers.
        with tempfile.TemporaryDirectory(prefix=workdirs.prefix("nuclei")) as work:
            if "," in work:
                # Nuclei reads a comma in -templates as the end of one entry.
                return EngineResult(
                    self.engine,
                    True,
                    [],
                    "not run — the directory for temporary files has a comma in its "
                    f"name ({os.path.dirname(work)}), which Nuclei reads as a separator",
                )
            home, tmp, library = (os.path.join(work, d) for d in ("home", "tmp", "templates"))
            for directory in (home, tmp, library):
                os.mkdir(directory, 0o700)
            # Nuclei is given copies of the screened templates, not the
            # library: what it reads is what was screened, and no file's name
            # in the library can say anything to it.
            screened = nuclei_screen.screen(
                templates_dir,
                allow_unsafe_methods=allow_unsafe_methods,
                severities=frozenset(severities) if severities else None,
                copy_to=library,
                # A template that names a port or a host the scope proxy would
                # refuse is not run at all.
                ports=scope_ports(base_url),
                host=urlsplit(base_url).hostname,
                # Over HTTPS the scope proxy sees no path: a template written
                # to one the target excludes is held back before it runs.
                base_path=urlsplit(base_url).path,
                excluded_paths=tuple(excluded_paths),
            )
            held: dict[str, Any] = {
                "held_back": screened.note(),
                "held_back_templates": tuple(sorted(screened.held_ids)),
            }
            if not screened.allowed:
                return EngineResult(
                    self.engine,
                    True,
                    [],
                    "not run — no template in the library may run in this scan",
                    **held,
                )
            ran: dict[str, Any] = {
                "template_ids": tuple(sorted(set(screened.allowed_ids))),
                "templates": len(screened.allowed),
            }
            targets_file = None
            # One address a line: an address that could start a line of its own
            # would be a second target, and not one the plan named.
            extra = [
                u
                for u in dict.fromkeys(urls or [])
                if u != base_url and not _UNSAFE_IN_A_LIST.search(u)
            ]
            if extra:
                targets_file = os.path.join(work, "targets.txt")
                with open(targets_file, "w", encoding="utf-8") as fh:
                    fh.write("\n".join([base_url, *extra]) + "\n")
            headers_file, unsendable = _write_headers(work, auth_headers, user_agent)
            command = self.command(
                base_url,
                proxy_url,
                library,
                headers_file,
                rate_limit,
                targets_file,
                request_timeout=request_timeout,
                severities=severities,
                allow_intrusive=allow_unsafe_methods,
                raw=raw,
            )
            try:
                # In a network of its own where the host allows it: what
                # Nuclei sends past its proxy then goes nowhere.
                argv = engine_hold.command(command, proxy_url)
            except engine_hold.Unavailable as e:
                return EngineResult(self.engine, True, [], f"not run — {e}", **held)
            confined = argv is not command
            try:
                proc = subprocess.Popen(  # noqa: S603  (fixed argv, no shell)
                    argv,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    # Nothing to read: Nuclei takes targets from a standard
                    # input that is a pipe, and would wait on this process's.
                    stdin=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    # What Nuclei prints holds what the target sent. One byte
                    # that is not UTF-8 must not end the reader: the process
                    # then blocks on a full pipe until its time limit, and
                    # every result it had printed is lost.
                    errors="replace",
                    env=child_environment(home, tmp),
                    cwd=work,
                    # Stopping the run stops whatever Nuclei started as well.
                    start_new_session=True,
                )
            except OSError as e:
                return EngineResult(self.engine, True, [], f"nuclei failed to start: {e}", **held)

            output = _NucleiOutput(on_progress, raw)
            # Results are read as they are printed and only the end of the
            # rest is kept: an hour of output is not held to be parsed after.
            _stdout, stderr, stopped = _wait(
                proc,
                limit,
                halt_check,
                output.line,
                group=True,
                on_stdout_line=output.line,
                keep_lines=KEPT_OUTPUT_LINES,
                max_line=MAX_RAW_OUTPUT_LINE if raw else MAX_OUTPUT_LINE,
            )

        stats = output.stats
        gaps = output.gaps()
        if unsendable:
            gaps.append(
                "not given to Nuclei, because a line break in it would read as a second "
                "header: " + ", ".join(unsendable)
            )
        if stopped == "halted":
            detail = "stopped by the kill switch"
        elif stopped == "timeout":
            detail = (
                f"stopped at its {format_duration(limit)} time limit{_progress(stats)} — "
                f"what it found is kept;{_full_run_estimate(stats, limit)}"
                f"{_full_run_advice(stats, limit, rate_limit or DEFAULT_NUCLEI_RATE_LIMIT)}"
            )
        elif proc.returncode:
            detail = (
                f"nuclei exited with code {proc.returncode}: "
                f"{_name_copies(_error_line(stderr), screened)}"
            )
        elif "templates" in stats:
            detail = f"{stats['templates']} templates run" + (
                f" against {len(extra) + 1} addresses" if extra else ""
            )
            if stats["templates"] < len(screened.allowed):
                # Nuclei's ``templates`` figure is the number it loaded, counted
                # before it folds templates that send the same request into
                # one. The screen hands over only templates it expects Nuclei
                # to load, one for an id; fewer loaded means Nuclei found
                # something wrong with one (a matcher type or an option it
                # does not know), did not run it, and — silent — did not say.
                gaps.insert(
                    0,
                    f"Nuclei loaded {stats['templates']} of the {len(screened.allowed)} "
                    "templates it was handed",
                )
        else:
            detail = ""
        return EngineResult(
            self.engine,
            True,
            output.findings,
            detail,
            stats.get("requests"),
            stopped == "timeout",
            errors=stats.get("errors"),
            incomplete="; ".join(gaps),
            exchanges=tuple(output.exchanges),
            confined=confined,
            **ran,
            **held,
        )


def _write_headers(
    work: str, headers: dict[str, str] | None, user_agent: str | None
) -> tuple[str | None, list[str]]:
    """Write the headers Nuclei is to send to a file in the run's directory,
    one a line. Returns (the file, or None when there is nothing to send; the
    names of headers left out because they could not be one line)."""
    sent = dict(headers or {})
    # A User-Agent among the target's own headers is the one to use.
    if user_agent and not any(name.lower() == "user-agent" for name in sent):
        sent["User-Agent"] = user_agent
    lines: list[str] = []
    unsendable: list[str] = []
    for name, value in sent.items():
        line = f"{name}: {value}"
        if _UNSAFE_IN_A_HEADER.search(line) or not name.strip():
            unsendable.append(_UNSAFE_IN_A_HEADER.sub("?", name)[:40] or "(no name)")
        else:
            lines.append(line)
    if not lines:
        return None, unsendable
    path = os.path.join(work, "headers.txt")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    return path, unsendable


_COPY_NAME = re.compile(r"(?:\S*/)?(t\d{6}\.yaml)")


def _name_copies(text: str, screened: nuclei_screen.Screened) -> str:
    """``text`` with the run's own copy of a template named as the library
    knows it: by its id and the name of its file."""

    def named(m: re.Match[str]) -> str:
        source = screened.copies.get(m.group(1))
        if source is None:
            return m.group(0)
        template = screened.allowed_ids[int(m.group(1)[1:7]) - 1]
        return f"{template} ({_UNSAFE_IN_A_LIST.sub('?', os.path.basename(source))[:80]})"

    return _COPY_NAME.sub(named, text)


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


def _lines(stream: Any, max_line: int | None) -> Iterator[str]:
    """The lines of a process's output. One longer than ``max_line`` is given
    as its first ``max_line`` characters and the rest of it is read and
    dropped: a reader that waits for the end of a line holds all of it."""
    readline = getattr(stream, "readline", None)
    if max_line is None or readline is None:
        yield from stream
        return
    while line := readline(max_line):
        yield line
        while len(line) == max_line and not line.endswith("\n"):
            line = readline(max_line)  # the over-long line's tail


def _wait(
    proc: subprocess.Popen,
    limit: float,
    halt_check: Callable[[], bool] | None,
    on_stderr_line: Callable[[str], None] | None = None,
    *,
    group: bool = False,
    on_stdout_line: Callable[[str], None] | None = None,
    keep_lines: int | None = None,
    max_line: int | None = None,
) -> tuple[str, str, str]:
    """Collect a process's output as it is written (stderr lines go to
    ``on_stderr_line`` live), stopping it early on the kill switch or the time
    limit. ``group`` stops its whole process group: a launcher script and the
    program it started. Returns (stdout, stderr, "" | "halted" | "timeout").

    What is held is bounded when the caller says so: with ``on_stdout_line``
    the standard output is handed over a line at a time and not kept (it comes
    back as ""), ``keep_lines`` keeps only that many of the last lines, and
    ``max_line`` cuts a line that is longer."""
    out: deque[str] = deque(maxlen=0 if on_stdout_line is not None else keep_lines)
    err: deque[str] = deque(maxlen=keep_lines)

    def pump(stream: Any, sink: deque[str], each: Callable[[str], None] | None) -> None:
        for line in _lines(stream, max_line):
            sink.append(line)
            if each is not None:
                # A reader that stops leaves the process blocked on a full
                # pipe until its time limit: whatever a line does to the
                # caller, the next one is still read.
                try:
                    each(line)
                except Exception:
                    log.exception("a line of an engine's output could not be handled")

    readers = [
        threading.Thread(target=pump, args=(proc.stdout, out, on_stdout_line), daemon=True),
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
        allow_unsafe_methods: bool = False,
        request_timeout: float | None = None,
        severity_floor: Severity | None = None,
        active: zap.Active | None = None,
    ) -> EngineResult:
        """``active`` makes the run an active scan (app/scanning/zap.py): only
        with the destructive authorization — without it the scope proxy would
        refuse every attack that is not a GET, and a scan that attacked half
        of what it said is not one to run."""
        if not self.is_available():
            return EngineResult(
                self.engine, False, [], "ZAP (zap.sh) is not installed on this host"
            )
        if active is not None and not allow_unsafe_methods:
            return EngineResult(
                self.engine,
                True,
                [],
                "ZAP's active scan was not run: this scan does not carry the destructive "
                "authorization",
                incomplete="the active scan was not run",
            )
        settings = get_settings()
        # Scan configuration → Engine settings, frozen into the plan.
        limit = timeout or scan_settings.DEFAULTS.zap_timeout_seconds
        # A scoped scan: the addresses its plan requests, and how many it was
        # given that are under an excluded path and so are not among them.
        scoped = [u for u in dict.fromkeys(urls or []) if u != base_url]
        requested = zap.requested_urls(base_url, urls, excluded_paths)
        excluded = len(scoped) + 1 - len(requested) if scoped else 0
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
                        active=active,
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
            # ZAP's own port is free when it is chosen, and another scan's ZAP
            # may take it before this one asks. ZAP then stops at once and
            # says so; it is started once more, with another port.
            for attempt in (1, 2):
                command = self.command(
                    proxy_url,
                    home,
                    plan_path,
                    port=zap.free_port(),
                    user_agent=user_agent,
                    rate_limit=rate_limit,
                )
                try:
                    # In a network of its own where the host allows it: an
                    # add-on that connects by itself then reaches nothing.
                    argv = engine_hold.command(command, proxy_url)
                except engine_hold.Unavailable as e:
                    return EngineResult(self.engine, True, [], f"not run — {e}")
                confined = argv is not command
                try:
                    proc = subprocess.Popen(  # noqa: S603  (fixed argv, no shell)
                        argv,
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
                stdout, stderr, stopped = _wait(
                    proc,
                    limit,
                    halt_check,
                    group=True,
                    keep_lines=KEPT_OUTPUT_LINES,
                    max_line=MAX_OUTPUT_LINE,
                )
                report = _read_text(os.path.join(work, f"{zap.REPORT_NAME}.json"))
                output = stdout + "\n" + stderr
                if (
                    attempt == 1
                    and not stopped
                    and report is None
                    and proc.returncode
                    and zap.port_was_taken(output)
                ):
                    continue
                break

        # A report ZAP was stopped in the middle of writing is not one.
        written = zap.is_report(report)
        findings = zap.parse_report(report or "", base_url) if written else []
        incomplete = ""
        if stopped == "halted":
            detail = "stopped by the kill switch"
        elif stopped == "timeout" and written:
            detail = (
                f"stopped at its {format_duration(limit)} time limit after it wrote its "
                "report: ZAP had not exited by itself — what it reported is kept"
            )
        elif stopped == "timeout":
            detail = (
                f"stopped at its {format_duration(limit)} time limit before it wrote its "
                "report — raise the ZAP time limit in Scan configuration"
            )
        elif report is None:
            detail = f"zap exited with code {proc.returncode}: {zap.error_line(output)}"
        elif not written:
            detail = (
                f"zap exited with code {proc.returncode} and its report could not be read: "
                f"{zap.error_line(output)}"
            )
        elif proc.returncode == 1:
            # The plan reported an error, and still wrote a report.
            detail = f"zap exited with code 1: {zap.error_line(output)} — what it reported is kept"
        elif active is not None:
            seeds = len(zap.seed_requests(base_url, active, excluded_paths))
            failed = min(zap.requests_failed(output), seeds)
            detail = (
                f"active scan of {seeds - failed} request(s) with "
                f"{len(zap_rules.enabled(active.stored_xss))} vetted rule(s)"
            )
            if failed:
                incomplete = f"{failed} of {seeds} requests to attack could not be made"
            elif not seeds:
                incomplete = "nothing to attack was handed over"
        elif scoped:
            # Only what was asked for and answered: not an address left out
            # for its path, and not one whose request failed.
            failed = min(zap.requests_failed(output), len(requested))
            read = len(requested) - failed
            detail = f"{read} address{'' if read == 1 else 'es'} requested and read"
            if excluded:
                detail += f"; {excluded} under an excluded path left out"
            if failed:
                incomplete = f"{failed} of {len(requested)} addresses could not be requested"
            elif not requested:
                incomplete = "every address it was given is under an excluded path"
        else:
            found = zap.urls_found(output)
            detail = "" if found is None else f"the spider found {found} URLs"
        return EngineResult(
            self.engine,
            True,
            findings,
            detail,
            None,
            stopped == "timeout",
            incomplete=incomplete,
            noted=tuple(zap.noted(report or "", base_url)) if written else (),
            confined=confined,
        )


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
    """The path of the address a result matched at, without its query: what
    follows the "?" is often a value made up for that one request, and a
    finding filed under it would be a new finding at every scan. A result
    that names only a host (``app.example:8443``) is at "/"."""
    if "://" not in url:
        return "/"
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


# The table of adapters, by the name each runs as. It is the contract's own
# table, and the two that ship are entered through its registration point,
# which holds each to the contract.
ENGINES: dict[str, Engine] = engine_contract.table()
engine_contract.register(NucleiEngine())
engine_contract.register(ZapEngine())


def zap_available() -> bool:
    """Whether a plan can include ZAP: it needs nothing but its program."""
    return ENGINES[ScanEngine.ZAP].is_available()
