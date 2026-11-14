"""ZAP's side of a passive scan: the plan it is given and the report it writes.

ZAP runs headless, once per scan, as its Automation Framework runs a plan
(``zap.sh -cmd -autorun plan.yaml``) and exits. :class:`app.scanning.engines.
ZapEngine` starts and stops the process; this module is what goes in and what
comes out:

  - :func:`build_plan` — the plan. A scan of a whole target is ZAP's spider
    (links and GET forms; POST forms are not submitted) followed by the passive
    scanner reading what the spider fetched. A scan scoped to approved
    functions requests each of them once instead, and the spider does not run.
    There is no active-scan job in either: ZAP sends no attack request.
  - :func:`config_args` — the options that are not part of a plan: the scope
    proxy every request goes through, ZAP's own listening port, the
    User-Agent and the request rate.
  - :func:`parse_report` — ZAP's ``traditional-json`` report as findings, one
    per alert rule.

Option names, the plan's schema and the report's fields are those of ZAP
2.17.0 and the add-ons it ships with (automation 0.58.0, spider 0.18.0, pscan
0.6.0, reports 0.43.0, network 0.25.0, replacer 21); see zaproxy.org/docs.
"""

from __future__ import annotations

import json
import re
import socket
from typing import Any
from urllib.parse import urlsplit

from app.enums import Confidence, ScanEngine, Severity
from app.scanning.normalize import RawFinding
from app.scanning.transport import path_is_excluded

CONTEXT = "target"
REPORT_NAME = "zap-report"
# A gentle spider: the request rate is capped separately (config_args).
SPIDER_THREADS = 2
SPIDER_MAX_DEPTH = 5
# One rule firing on every page of a site says the same thing each time.
MAX_ALERTS_PER_RULE = 50
MAX_INSTANCES_SHOWN = 10
# Starting ZAP and writing its report, out of a run's time limit.
_OVERHEAD_SECONDS = 60

_DEFAULT_PORTS = {"http": 80, "https": 443}

_RISK = {"0": Severity.INFO, "1": Severity.LOW, "2": Severity.MEDIUM, "3": Severity.HIGH}
# 0 is "false positive": the rule itself says not to report it.
_CONFIDENCE = {
    "1": Confidence.LOW,
    "2": Confidence.MEDIUM,
    "3": Confidence.HIGH,
    "4": Confidence.HIGH,  # confirmed by a person in ZAP's own UI
}


def context_url(base_url: str) -> str:
    """``base_url`` as ZAP's context takes it: no default port (a context with
    one matches nothing), and a path — without one, "everything under
    http://app.example" would take in http://app.example.other as well."""
    parts = urlsplit(base_url)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    netloc = host if port in (None, _DEFAULT_PORTS.get(parts.scheme)) else f"{host}:{port}"
    return f"{parts.scheme}://{netloc}{parts.path or '/'}"


def origin_pattern(base_url: str) -> str:
    """A regex for every URL of ``base_url``'s origin — its scheme, host and
    port — and of no other. It reads the same whether ZAP asks for the whole
    URL to match or for a match somewhere in it."""
    parts = urlsplit(base_url)
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    default = _DEFAULT_PORTS.get(parts.scheme)
    port = parts.port or default
    # A URL may or may not spell out its scheme's own port.
    port_part = f"(?::{port})?" if port == default else f":{port}"
    return f"(?i)^{re.escape(parts.scheme)}://{re.escape(host)}{port_part}(?:[/?#].*)?$"


def requested_urls(
    base_url: str, urls: list[str] | None, excluded_paths: tuple[str, ...] = ()
) -> list[str]:
    """The addresses a scoped scan's plan requests, one job each: the base
    address and the approved functions, without those under an excluded path.
    Empty for a scan of a whole target, where the spider runs instead."""
    scoped = [u for u in dict.fromkeys(urls or []) if u != base_url]
    if not scoped:
        return []
    return [u for u in [base_url, *scoped] if path_is_excluded(u, excluded_paths) is None]


def exclude_patterns(excluded_paths: tuple[str, ...]) -> list[str]:
    """The target's excluded path prefixes as the regexes ZAP's context takes:
    a URL under one is outside the context, and the spider does not fetch it."""
    return [f"https?://[^/]+{re.escape(prefix)}.*" for prefix in excluded_paths]


def durations(limit: float) -> tuple[int, int]:
    """(spider, passive-scan wait) in whole minutes — ZAP's unit — out of a time
    limit in seconds. They are sized to end inside the limit, so that ZAP
    normally stops by itself and writes its report."""
    usable = max(0.0, limit - _OVERHEAD_SECONDS)
    return max(1, int(usable * 0.6 // 60)), max(1, int(usable * 0.25 // 60))


def build_plan(
    base_url: str,
    *,
    report_dir: str,
    limit: float,
    urls: list[str] | None = None,
    auth_headers: dict[str, str] | None = None,
    excluded_paths: tuple[str, ...] = (),
    user_agent: str | None = None,
) -> dict[str, Any]:
    """The Automation Framework plan for one scan. ``urls`` are the approved
    function addresses of a scoped scan: with them the spider stays off."""
    start = context_url(base_url)
    spider_minutes, wait_minutes = durations(limit)
    jobs: list[dict[str, Any]] = [
        {
            "type": "passiveScan-config",
            "parameters": {"scanOnlyInScope": True, "maxAlertsPerRule": MAX_ALERTS_PER_RULE},
        }
    ]
    if auth_headers:
        # The session of an authenticated scan (and the target's extra headers):
        # each is set on every request ZAP sends to the target's own origin,
        # and on no other — a page's links lead the spider elsewhere, and the
        # session is not for whoever is there. (Replacer rule, ``url``: "a
        # regex which will be used to match URLs, if empty then it will match
        # all".)
        sent_to = origin_pattern(base_url)
        jobs.append(
            {
                "type": "replacer",
                "parameters": {"deleteAllRules": True},
                "rules": [
                    {
                        "description": f"riftscope-header-{i}",
                        "url": sent_to,
                        "matchType": "req_header",
                        "matchString": name,
                        "matchRegex": False,
                        "replacementString": value,
                    }
                    for i, (name, value) in enumerate(auth_headers.items(), start=1)
                ],
            }
        )
    scoped = [u for u in dict.fromkeys(urls or []) if u != base_url]
    if scoped:
        # One job per address: a request that fails ends its job, and must not
        # take the addresses after it along.
        for url in requested_urls(base_url, urls, excluded_paths):
            jobs.append({"type": "requestor", "requests": [{"url": url, "method": "GET"}]})
    else:
        spider: dict[str, Any] = {
            "context": CONTEXT,
            "url": start,
            "maxDuration": spider_minutes,
            "maxDepth": SPIDER_MAX_DEPTH,
            "threadCount": SPIDER_THREADS,
            # Non-destructive: links and GET forms only, and a logout link is
            # not followed (it would end an authenticated session).
            "postForm": False,
            "logoutAvoidance": True,
        }
        if user_agent:
            spider["userAgent"] = user_agent
        jobs.append({"type": "spider", "parameters": spider})
    jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": wait_minutes}})
    jobs.append(
        {
            "type": "report",
            "parameters": {
                "template": "traditional-json",
                "reportDir": report_dir,
                "reportFile": REPORT_NAME,
                "displayReport": False,
            },
        }
    )
    return {
        "env": {
            "contexts": [
                {
                    "name": CONTEXT,
                    "urls": [start],
                    "excludePaths": exclude_patterns(excluded_paths),
                }
            ],
            "parameters": {
                # A job that fails does not end the plan: with this on, one
                # address that cannot be requested stops ZAP before the report
                # job, and what it saw of every other address is lost. ZAP
                # still exits with 1 after an error, which is how the run is
                # known to be incomplete (ZapEngine.run).
                "failOnError": False,
                "failOnWarning": False,
                "progressToStdout": True,
            },
        },
        "jobs": jobs,
    }


def free_port() -> int:
    """A port nothing listens on, for ZAP's own proxy: it opens one even when
    it only runs a plan, and stops if the port is taken (two scans at once).
    The port is free when this returns and may not be a moment later, when ZAP
    asks for it: see :func:`port_was_taken`."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


_PORT_TAKEN = re.compile(
    r"address already in use|cannot listen on port|port \d+ is already in use", re.IGNORECASE
)


def port_was_taken(output: str) -> bool:
    """Whether ZAP's output says it could not open its own port: something
    else took it between :func:`free_port` and ZAP's start."""
    return _PORT_TAKEN.search(output) is not None


def config_args(
    proxy_url: str,
    *,
    port: int,
    user_agent: str | None = None,
    rate_limit: int | None = None,
) -> list[str]:
    """``-config`` options, applied before ZAP sends anything."""
    proxy = urlsplit(proxy_url)
    pairs: dict[str, str] = {
        # Every request ZAP sends goes to the scope proxy, which refuses what is
        # out of scope. A fresh home directory holds no exclusion from it.
        "network.connection.httpProxy.enabled": "true",
        "network.connection.httpProxy.host": proxy.hostname or "127.0.0.1",
        "network.connection.httpProxy.port": str(proxy.port or 80),
        "network.localServers.mainProxy.address": "127.0.0.1",
        "network.localServers.mainProxy.port": str(port),
    }
    if user_agent:
        pairs["network.connection.defaultUserAgent"] = user_agent
    if rate_limit:
        # One rule for every host, counted together. ZAP's rate is whole
        # requests per second; it cannot go below one.
        rule = "network.ratelimit.rules.rule(0)"
        pairs.update(
            {
                f"{rule}.description": "riftscope",
                f"{rule}.enabled": "true",
                f"{rule}.matchStr": ".*",
                f"{rule}.regex": "true",
                f"{rule}.reqsPerSec": str(max(1, int(rate_limit))),
                f"{rule}.groupBy": "RULE",
            }
        )
    args: list[str] = []
    for key, value in pairs.items():
        args += ["-config", f"{key}={value}"]
    return args


# ── The report ───────────────────────────────────────────────────────────────


def _text(value: Any) -> str:
    """A report field that ZAP wraps in <p>…</p>, as plain paragraphs."""
    text = str(value or "")
    text = re.sub(r"</p>\s*<p>", "\n", text)
    return re.sub(r"^\s*<p>|</p>\s*$", "", text).strip()


def _path(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


def _instance_line(instance: dict[str, Any]) -> str:
    line = f"{instance.get('method') or 'GET'} {instance.get('uri') or ''}".strip()
    if instance.get("param"):
        line += f" [{instance['param']}]"
    if instance.get("evidence"):
        line += f" — {str(instance['evidence'])[:200]}"
    return line


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def is_report(text: str | None) -> bool:
    """Whether ``text`` is a report ZAP finished writing."""
    try:
        return isinstance(json.loads(text or ""), dict)
    except (json.JSONDecodeError, TypeError):
        return False


def parse_report(text: str, base_url: str | None = None) -> list[RawFinding]:
    """Findings from a ``traditional-json`` report: one per alert rule, with the
    places it fired as evidence.

    ZAP lists an alert once per site with every URL it fired on. A missing
    header fires on each page, so a finding per URL would say one thing dozens
    of times; the rule is the finding. Its endpoint is the shortest path it
    fired on, which stays the same from scan to scan while that page exists.

    With ``base_url``, only what ZAP saw on the target's own host is read: the
    report has a site for every host a page led to, and an alert about a
    content network's response is not a finding on the target."""
    try:
        report = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return []
    sites = report.get("site") if isinstance(report, dict) else None
    if isinstance(sites, dict):
        sites = [sites]
    own = _host(base_url) if base_url else ""
    alerts: dict[str, dict[str, Any]] = {}
    for site in sites or []:
        if not isinstance(site, dict):
            continue
        named = _host(str(site.get("@name") or ""))
        if own and named and named != own:
            continue
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict) or str(alert.get("confidence")) == "0":
                continue
            ref = str(alert.get("alertRef") or alert.get("pluginid") or alert.get("name") or "")
            if not ref:
                continue
            fired = [i for i in alert.get("instances") or [] if isinstance(i, dict)]
            if own and not named:
                # A site that does not say whose it is: go by where it fired.
                fired = [i for i in fired if _host(str(i.get("uri") or "")) == own]
                if not fired:
                    continue
            kept = alerts.setdefault(ref, {**alert, "instances": []})
            kept["instances"] += fired
    findings: list[RawFinding] = []
    for ref, alert in alerts.items():
        instances: list[dict[str, Any]] = alert["instances"]
        paths = sorted(
            {_path(str(i.get("uri") or "")) for i in instances}, key=lambda p: (len(p), p)
        )
        lines = [_instance_line(i) for i in instances[:MAX_INSTANCES_SHOWN]]
        if len(instances) > MAX_INSTANCES_SHOWN:
            lines.append(f"… and {len(instances) - MAX_INSTANCES_SHOWN} more")
        try:
            cwe_id = int(str(alert.get("cweid") or "0"))
        except ValueError:
            cwe_id = 0
        description = _text(alert.get("desc"))
        other = _text(alert.get("otherinfo"))
        if other:
            description = f"{description}\n\n{other}".strip()
        name = str(alert.get("name") or alert.get("alert") or f"ZAP alert {ref}")
        findings.append(
            RawFinding(
                title=name,
                description=description or name,
                severity=_RISK.get(str(alert.get("riskcode")), Severity.INFO),
                confidence=_CONFIDENCE.get(str(alert.get("confidence")), Confidence.MEDIUM),
                cwe=f"CWE-{cwe_id}" if cwe_id > 0 else "CWE-0",
                owasp_category="",
                cvss_vector="",
                endpoint=paths[0] if paths else "/",
                # The rule is what tells two alerts on one page apart.
                param=f"zap-{ref}"[:200],
                evidence="\n".join(lines)[:1000],
                engine=ScanEngine.ZAP,
                remediation=_text(alert.get("solution")),
                references=[
                    line.strip()
                    for line in _text(alert.get("reference")).splitlines()
                    if line.strip().startswith(("http://", "https://"))
                ],
            )
        )
    return findings


_URLS_FOUND = re.compile(r"found (\d+) URLs?", re.IGNORECASE)


def urls_found(output: str) -> int | None:
    """How many URLs the spider said it found, from ZAP's progress lines."""
    matches = _URLS_FOUND.findall(output)
    return int(matches[-1]) if matches else None


_REQUEST_FAILED = re.compile(r"\brequestor\b.*\b(?:error|failed|unable)\b", re.IGNORECASE)


def requests_failed(output: str) -> int:
    """How many of a scoped scan's addresses ZAP said it could not request,
    from its progress lines (one requestor job an address)."""
    return sum(1 for line in output.splitlines() if _REQUEST_FAILED.search(line))


def error_line(output: str) -> str:
    """The line of ZAP's output likeliest to say why a plan failed."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    for line in reversed(lines):
        if re.search(r"error|exception|failed|unable", line, re.IGNORECASE):
            return line[:300]
    return lines[-1][:300] if lines else "no output"
