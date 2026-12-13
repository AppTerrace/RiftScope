"""ZAP's side of a scan: the plan it is given and the report it writes.

ZAP runs headless, once per scan, as its Automation Framework runs a plan
(``zap.sh -cmd -autorun plan.yaml``) and exits. :class:`app.scanning.engines.
ZapEngine` starts and stops the process; this module is what goes in and what
comes out:

  - :func:`build_plan` — the plan. A scan of a whole target is ZAP's spider
    (links and GET forms; POST forms are not submitted) followed by the passive
    scanner reading what the spider fetched. A scan scoped to approved
    functions requests each of them once instead, and the spider does not run.
    There is no active-scan job in either: ZAP sends no attack request.
    An **active** scan (:class:`Active`; both keys of the destructive
    authorization) is a third plan: no spider — ZAP attacks what the plan
    lists, not what it finds — one request for each page, form and function
    the run hands it, and then ZAP's active scanner over exactly those, with
    a policy that switches every rule off but the vetted ones
    (app/scanning/zap_rules.py).
  - :func:`config_args` — the options that are not part of a plan: the scope
    proxy every request goes through, ZAP's own listening port, the
    User-Agent and the request rate.
  - :func:`parse_report` — ZAP's ``traditional-json-plus`` report as findings, one
    per alert rule.

Option names, the plan's schema and the report's fields are those of ZAP
2.17.0 and the add-ons it ships with (automation 0.58.0, spider 0.18.0, pscan
0.6.0, reports 0.43.0, network 0.25.0, replacer 21); see zaproxy.org/docs.
"""

from __future__ import annotations

import contextlib
import json
import re
import secrets
import socket
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from app.enums import Confidence, ScanEngine, Severity
from app.scanning import actions, exchanges, reflection, zap_rules
from app.scanning.exchanges import Exchange, Proof
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestBudgetExhausted,
    RequestFailed,
    path_is_excluded,
)

CONTEXT = "target"
REPORT_NAME = "zap-report"
# The JSON report that also carries, for each place an alert fired, the
# request ZAP sent and the answer it got: a finding's proof.
REPORT_TEMPLATE = "traditional-json-plus"
# A gentle spider: the request rate is capped separately (config_args).
SPIDER_THREADS = 2
SPIDER_MAX_DEPTH = 5
# One rule firing on every page of a site says the same thing each time.
MAX_ALERTS_PER_RULE = 50
MAX_INSTANCES_SHOWN = 10
# Starting ZAP and writing its report, out of a run's time limit.
_OVERHEAD_SECONDS = 60
# An active scan: what it is handed to attack, how many requests at once, and
# how many findings one rule may file (a rule that fires on every parameter
# of every page says one thing many times).
MAX_SEEDS = 150
ACTIVE_THREADS = 2
MAX_ACTIVE_ALERTS_PER_RULE = 20


@dataclass(frozen=True)
class Seed:
    """One request an active scan starts from: a page, a form as a browser
    would send it, a function. ZAP attacks its parameters — those of the
    address, and of the body."""

    method: str  # GET or POST
    url: str
    data: str = ""  # a form's body, urlencoded ("" for a GET)


@dataclass(frozen=True)
class Active:
    """What makes a plan an active scan: what to attack, and whether the
    rules that leave script on the target are among those that run."""

    seeds: tuple[Seed, ...]
    stored_xss: bool = False


_DEFAULT_PORTS = {"http": 80, "https": 443}

# Kinds of note listed for one run.
MAX_NOTED = 30
# Pauses ZAP reports that a run asks about again, and what each costs: the
# request with ZAP's value and without it, twice each, turn about.
MAX_TIMING_CLAIMS = 6
TIMING_REQUESTS = 4
# How much longer the request must take with the value, each time, to be a
# pause and not a slow answer.
_PAUSE_MS = 1000
_PAUSE_FACTOR = 2.0
_TIMED = re.compile(r"time[- ]?based|timing", re.IGNORECASE)
# Values ZAP says a page wrote back as markup that a run asks about again:
# the request once with a marker of the scan's own (no script), and the page
# it leads to.
MAX_REFLECTION_CLAIMS = 6
REFLECTION_REQUESTS = 2
_REFLECTED = re.compile(r"cross[- ]site scripting \(reflected\)", re.IGNORECASE)


@dataclass(frozen=True)
class TimingClaim:
    """A request ZAP says took longer because of the value it wrote into one
    parameter: the request as ZAP sent it."""

    method: str
    url: str
    body: str
    param: str
    attack: str


@dataclass(frozen=True)
class ReflectionClaim:
    """A request ZAP says was answered with the value of one parameter
    written back as markup: the request as ZAP sent it, without its value."""

    method: str
    url: str
    body: str
    param: str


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


def action_patterns(words: frozenset[str] = actions.ACTION_WORDS) -> list[str]:
    """The links named for what asking for them does (``/cart/add``,
    ``/users/5/delete``, ``?remove=1``), as regexes ZAP's context takes: its
    spider walks a site by GET, and a link that changes something each time
    it is asked for is not one a scan without both keys follows. The built-in
    crawl leaves these alone (app/scanning/actions.py); ZAP's spider did not.

    A word counts in one of the last two segments of the path, or in the
    name of a query parameter, set off from what is around it by anything
    that is not a letter or a digit — as the crawl reads them. Written
    broader than the crawl's rule in one respect: a file named for an action
    (``delete.png``) is left alone too, which costs a spider nothing."""
    if not words:
        return []
    any_word = "|".join(sorted(re.escape(w) for w in words))
    edge, inside = "[^a-z0-9/?#]", "[^/?#]"
    segment = f"(?:{inside}*{edge})?(?:{any_word})(?:{edge}{inside}*)?"
    name = f"(?:[^=&#]*[^a-z0-9=&#])?(?:{any_word})(?:[^a-z0-9=&#][^=&#]*)?"
    return [
        # …in the last segment of the path, or the one before it.
        f"(?i)https?://[^/?#]+(?:/{inside}*)*/{segment}(?:/{inside}*)?/?(?:[?#].*)?",
        # …or in the name of a query parameter.
        f"(?i)https?://[^?#]*\\?(?:[^#]*&)?{name}(?:=[^&#]*)?(?:[&#].*)?",
    ]


def durations(limit: float) -> tuple[int, int]:
    """(spider, passive-scan wait) in whole minutes — ZAP's unit — out of a time
    limit in seconds. They are sized to end inside the limit, so that ZAP
    normally stops by itself and writes its report."""
    usable = max(0.0, limit - _OVERHEAD_SECONDS)
    return max(1, int(usable * 0.6 // 60)), max(1, int(usable * 0.25 // 60))


def active_durations(limit: float) -> tuple[int, int, int]:
    """(the active scan, one rule of it, the passive-scan wait) in whole
    minutes out of a time limit in seconds, sized to end inside it."""
    usable = max(0.0, limit - _OVERHEAD_SECONDS)
    scan = max(1, int(usable * 0.75 // 60))
    return scan, max(1, scan // 4), max(1, int(usable * 0.1 // 60))


def seed_requests(
    base_url: str, active: Active, excluded_paths: tuple[str, ...] = ()
) -> list[dict[str, Any]]:
    """The requests an active scan's plan makes before it attacks, one job
    each: the seeds on the target's own origin that are not under an
    excluded path, without repeats."""
    own = re.compile(origin_pattern(base_url))
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for seed in active.seeds:
        method = seed.method.upper()
        key = (method, seed.url, seed.data)
        if method not in ("GET", "POST") or key in seen or not own.match(seed.url):
            continue
        if path_is_excluded(seed.url, excluded_paths) is not None:
            continue
        seen.add(key)
        request: dict[str, Any] = {"url": seed.url, "method": method}
        if method == "POST":
            request["headers"] = ["Content-Type:application/x-www-form-urlencoded"]
            request["data"] = seed.data
        out.append(request)
        if len(out) >= MAX_SEEDS:
            break
    return out


def build_plan(
    base_url: str,
    *,
    report_dir: str,
    limit: float,
    urls: list[str] | None = None,
    auth_headers: dict[str, str] | None = None,
    excluded_paths: tuple[str, ...] = (),
    user_agent: str | None = None,
    active: Active | None = None,
) -> dict[str, Any]:
    """The Automation Framework plan for one scan. ``urls`` are the approved
    function addresses of a scoped scan: with them the spider stays off.
    ``active`` makes it an active scan: the spider stays off, each seed is
    requested once, and ZAP's active scanner then attacks what was requested
    with the vetted rules alone."""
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
    if active is not None:
        scan_minutes, rule_minutes, wait_minutes = active_durations(limit)
        # What is attacked is what is requested here, and nothing else: no
        # spider runs, so nothing ZAP might find by itself is in its tree.
        for request in seed_requests(base_url, active, excluded_paths):
            jobs.append({"type": "requestor", "requests": [request]})
        jobs.append(
            {
                "type": "activeScan-config",
                "parameters": {
                    "maxRuleDurationInMins": rule_minutes,
                    "maxScanDurationInMins": scan_minutes,
                    "maxAlertsPerRule": MAX_ACTIVE_ALERTS_PER_RULE,
                    "handleAntiCSRFTokens": True,
                    "injectPluginIdInHeader": False,
                    "threadPerHost": ACTIVE_THREADS,
                },
                # Where a value is written: the parameters of an address and
                # of a body. Not the path, a header or a cookie — the session
                # is in those — and not through a script of ZAP's.
                "inputVectors": {
                    "urlQueryStringAndDataDrivenNodes": {
                        "enabled": True,
                        "addParam": False,
                        "odata": False,
                    },
                    "postData": {
                        "enabled": True,
                        "multiPartFormData": False,
                        "xml": True,
                        "json": {"enabled": True, "scanNullValues": False},
                        "googleWebToolkit": False,
                        "directWebRemoting": False,
                    },
                    "urlPath": False,
                    "httpHeaders": {"enabled": False, "allRequests": False},
                    "cookieData": {"enabled": False, "encodeCookieValues": False},
                    "scripts": False,
                },
                "excludePaths": exclude_patterns(excluded_paths),
            }
        )
        jobs.append(
            {
                "type": "activeScan",
                "parameters": {
                    "context": CONTEXT,
                    "maxRuleDurationInMins": rule_minutes,
                    "maxScanDurationInMins": scan_minutes,
                    "addQueryParam": False,
                    "handleAntiCSRFTokens": True,
                    "injectPluginIdInHeader": False,
                    "scanHeadersAllRequests": False,
                    "threadPerHost": ACTIVE_THREADS,
                    "maxAlertsPerRule": MAX_ACTIVE_ALERTS_PER_RULE,
                },
                # Every rule off, then the vetted ones on: a rule this list
                # does not name does not run, whatever ZAP carries.
                "policyDefinition": zap_rules.policy(active.stored_xss),
            }
        )
    elif scoped:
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
                "template": REPORT_TEMPLATE,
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
                    # An active scan is handed its requests and walks nothing;
                    # a passive one's spider is kept off the links that do
                    # something when merely asked for.
                    "excludePaths": exclude_patterns(excluded_paths)
                    + ([] if active is not None else action_patterns()),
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


def _is_a_note(alert: dict[str, Any]) -> bool:
    """Whether ZAP itself rates an alert as information and no risk: "Modern
    Web Application", "Authentication Request Identified", a comment that
    holds a word of a list. It is telling its user where to look, not
    reporting a weakness, and filed as a finding it is one more thing to
    close that was never open."""
    return str(alert.get("riskcode")) == "0"


# Passive rules that report a pattern in the text of an answer and cannot say
# what the text is. "Timestamp Disclosure" (10096) fires on any run of digits
# that could be a date — an id, a price, a version; ZAP itself gives it its
# lowest confidence. It is listed for the run, never filed.
_TIMESTAMP_RULE = 10096
# "Application Error Disclosure" (90022) and "Information Disclosure - Debug
# Error Messages" (10023) look for the words of an error page. In a document
# the server hands out as text — a README, a changelog — the words are the
# document's own, not an error of the application: such a place is listed
# for the run, and the alert is filed only for the pages that are left.
_ERROR_TEXT_RULES = frozenset({90022, 10023})
_DOCUMENT_TYPES = ("text/plain", "text/markdown", "text/x-markdown")
# "Private IP Disclosure" (2) reads an answer for an address of a private
# network. Where the address is the scan's own callback listener's, the scan
# put it there — in a parameter, in a mutation's argument — and a page that
# shows back what it was sent (a log, a search) is not giving away the
# network it runs in: such a place is listed for the run, not filed.
_PRIVATE_IP_RULE = 2
_DOCUMENT_ENDINGS = (".md", ".markdown", ".txt", ".rst")


def _rule_number(ref: str) -> int:
    head = str(ref).split("-", 1)[0]
    return int(head) if head.isdigit() else 0


def _is_a_document(instance: dict[str, Any]) -> bool:
    """Whether the answer an alert fired on is a text document the server
    hands out as it is: by the type the answer names, or — where the report
    kept no headers — by the ending of its path."""
    _line, headers = _header_lines(str(instance.get("response-header") or ""))
    kind = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    kind = kind.split(";", 1)[0].strip().lower()
    if kind:
        return kind in _DOCUMENT_TYPES
    path = urlsplit(str(instance.get("uri") or "")).path.lower()
    return path.endswith(_DOCUMENT_ENDINGS)


def _is_the_listener(instance: dict[str, Any]) -> bool:
    """Whether the address an alert fired on is the host of RiftScope's own
    callback listener (False where none is configured)."""
    from app.oast import tokens

    listener = (urlsplit(tokens.public_url()).hostname or "").lower()
    evidence = str(instance.get("evidence") or "").strip().lower()
    return bool(listener) and evidence.split(":", 1)[0] == listener


def _filed(ref: str, alert: dict[str, Any], fired: list[dict[str, Any]]) -> list[Any] | None:
    """The places of a passive alert that are filed as a finding. ``None``:
    the alert is only listed for the run (:func:`noted`)."""
    if _is_a_note(alert):
        return None
    rule = _rule_number(ref)
    if rule == _TIMESTAMP_RULE:
        return None
    if rule in _ERROR_TEXT_RULES and fired:
        return [i for i in fired if not _is_a_document(i)] or None
    if rule == _PRIVATE_IP_RULE and fired:
        return [i for i in fired if not _is_the_listener(i)] or None
    return fired


def noted(text: str, base_url: str | None = None) -> list[str]:
    """What of ZAP's report is not filed (:func:`_filed`), for the run's own record:
    each kind of note once, with how many places it was made at. Read with
    the rules of :func:`parse_report` about whose host an alert is on."""
    try:
        report = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return []
    sites = report.get("site") if isinstance(report, dict) else None
    if isinstance(sites, dict):
        sites = [sites]
    own = _host(base_url) if base_url else ""
    places: dict[str, int] = {}
    for site in sites or []:
        if not isinstance(site, dict):
            continue
        named = _host(str(site.get("@name") or ""))
        if own and named and named != own:
            continue
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict) or str(alert.get("confidence")) == "0":
                continue
            ref = str(alert.get("alertRef") or alert.get("pluginid") or "")
            if zap_rules.is_active(ref):
                continue
            fired = [i for i in alert.get("instances") or [] if isinstance(i, dict)]
            if own and not named:
                fired = [i for i in fired if _host(str(i.get("uri") or "")) == own]
                if not fired:
                    continue
            filed = _filed(ref, alert, fired)
            aside = len(fired) - len(filed or [])
            if filed is not None and aside <= 0:
                continue
            name = _text(alert.get("name") or alert.get("alert")) or f"ZAP alert {ref}"
            places[name[:120]] = places.get(name[:120], 0) + max(aside, 1)
    return [f"{name} ({count})" for name, count in sorted(places.items())][:MAX_NOTED]


def parse_report(text: str, base_url: str | None = None) -> list[RawFinding]:
    """Findings from ZAP's JSON report (``REPORT_TEMPLATE``): one per alert
    rule, with the places it fired as evidence, and the request and answer
    ZAP kept for the place the finding is filed at as its proof.

    ZAP lists an alert once per site with every URL it fired on. A missing
    header fires on each page, so a finding per URL would say one thing dozens
    of times; the rule is the finding. Its endpoint is the shortest path it
    fired on, which stays the same from scan to scan while that page exists.

    What ZAP itself rates as information and no risk is not a finding, and
    neither is a match of words or digits that says nothing about what they
    are (:func:`_filed`): both are listed for the run (:func:`noted`).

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
        if zap_rules.is_active(ref):
            findings += _attack_findings(ref, alert, instances)
            continue
        filed = _filed(ref, alert, instances)
        if filed is None:
            continue  # said of the run (:func:`noted`), not filed
        instances = filed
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
                # What ZAP read on the page the finding is filed at.
                proof=next(
                    (
                        shown
                        for i in instances
                        if paths and _path(str(i.get("uri") or "")) == paths[0]
                        if (shown := _proof(i))
                    ),
                    [],
                ),
                remediation=_text(alert.get("solution")),
                references=[
                    line.strip()
                    for line in _text(alert.get("reference")).splitlines()
                    if line.strip().startswith(("http://", "https://"))
                ],
                check="zap.alert",
            )
        )
    return findings


def _header_lines(block: str) -> tuple[str, dict[str, str]]:
    """The first line of a header block ZAP kept, and its headers."""
    lines = block.replace("\r\n", "\n").split("\n")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, mark, value = line.partition(":")
        if mark and name.strip():
            key = name.strip()
            # Several cookies arrive a line each: kept as the client keeps them.
            headers[key] = f"{headers[key]}\n{value.strip()}" if key in headers else value.strip()
    return lines[0].strip(), headers


def _proof(instance: dict[str, Any]) -> list[Proof]:
    """The request ZAP sent and the answer it got for one place an alert
    fired, as the report's fuller template keeps them. Nothing where the
    report holds neither (a rule that fired on no message). The report
    escapes them for JSON and nothing else: they are read as they stand."""
    asked, request_headers = _header_lines(str(instance.get("request-header") or ""))
    answered, response_headers = _header_lines(str(instance.get("response-header") or ""))
    status = re.match(r"HTTP/\S+\s+(\d{3})", answered)
    method = asked.split(" ", 1)[0].upper()
    uri = str(instance.get("uri") or "")
    if not status or not method.isalpha() or not uri:
        return []
    body = str(instance.get("request-body") or "")
    return [
        Proof(
            Exchange(
                method=method[:10],
                url=uri,
                request_headers=request_headers,
                request_body=body.encode() if body else None,
                status=int(status.group(1)),
                response_headers={k.lower(): v for k, v in response_headers.items()},
                response_text=str(instance.get("response-body") or "")[
                    : exchanges.MAX_REMEMBERED_BODY
                ],
            ),
            exchanges.PROOF,
            around=str(instance.get("evidence") or "")[:200],
        )
    ]


def _attack_line(instance: dict[str, Any]) -> str:
    line = _instance_line(instance)
    if instance.get("attack"):
        line += f"\n  sent: {str(instance['attack'])[:300]}"
    return line


def _attack_findings(
    ref: str, alert: dict[str, Any], instances: list[dict[str, Any]]
) -> list[RawFinding]:
    """What an active rule found: one finding per address and parameter it
    was shown on — where a passive rule is one finding with every page it
    fired on. Filed under the parameter's own name, so that what a built-in
    attack class found at the same place for the same weakness is the same
    finding, not a second one."""
    try:
        cwe_id = int(str(alert.get("cweid") or "0"))
    except ValueError:
        cwe_id = 0
    name = str(alert.get("name") or alert.get("alert") or f"ZAP alert {ref}")
    description = _text(alert.get("desc")) or name
    places: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for instance in instances:
        try:
            path = urlsplit(str(instance.get("uri") or "")).path or "/"
        except ValueError:
            path = "/"
        places.setdefault((path, str(instance.get("param") or "")), []).append(instance)
    out: list[RawFinding] = []
    for (path, param), fired in sorted(places.items())[:MAX_ACTIVE_ALERTS_PER_RULE]:
        other = _text(fired[0].get("otherinfo"))
        out.append(
            RawFinding(
                claim=_timing_claim(name, fired[0]) or _reflection_claim(name, fired[0]),
                title=f"{name}: parameter '{param}'" if param else name,
                description=(f"{description}\n\n{other}".strip() if other else description),
                severity=_RISK.get(str(alert.get("riskcode")), Severity.INFO),
                confidence=_CONFIDENCE.get(str(alert.get("confidence")), Confidence.MEDIUM),
                cwe=f"CWE-{cwe_id}" if cwe_id > 0 else "CWE-0",
                owasp_category="",
                cvss_vector="",
                endpoint=path,
                param=(param or f"zap-{ref}")[:200],
                evidence="\n".join(_attack_line(i) for i in fired[:3])[:1000],
                engine=ScanEngine.ZAP,
                proof=_proof(fired[0]),
                remediation=_text(alert.get("solution")),
                references=[
                    line.strip()
                    for line in _text(alert.get("reference")).splitlines()
                    if line.strip().startswith(("http://", "https://"))
                ],
                check="zap.attack_alert",
            )
        )
    return out


def _timing_claim(name: str, instance: dict[str, Any]) -> TimingClaim | None:
    """What a rule that goes by time rests on, where the report holds it."""
    if not _TIMED.search(name):
        return None
    asked, _headers = _header_lines(str(instance.get("request-header") or ""))
    method = (asked.split(" ", 1)[0] or str(instance.get("method") or "")).upper()
    uri, param = str(instance.get("uri") or ""), str(instance.get("param") or "")
    attack = str(instance.get("attack") or "")
    if method not in ("GET", "POST") or not uri or not param or not attack:
        return None
    return TimingClaim(method, uri, str(instance.get("request-body") or ""), param, attack)


def _reflection_claim(name: str, instance: dict[str, Any]) -> ReflectionClaim | None:
    """What a claim of a reflected script rests on, where the report holds
    the request it was seen in."""
    if not _REFLECTED.search(name):
        return None
    asked, _headers = _header_lines(str(instance.get("request-header") or ""))
    method = (asked.split(" ", 1)[0] or str(instance.get("method") or "")).upper()
    uri, param = str(instance.get("uri") or ""), str(instance.get("param") or "")
    if method not in ("GET", "POST") or not uri or not param:
        return None
    return ReflectionClaim(method, uri, str(instance.get("request-body") or ""), param)


def _with_value(text: str, param: str, value: str) -> str | None:
    """A query or a form's body with ``param`` set to ``value``; None where
    it does not hold the parameter."""
    try:
        pairs = parse_qsl(text, keep_blank_values=True)
    except ValueError:
        return None
    if not any(name == param for name, _v in pairs):
        return None
    return urlencode([(name, value if name == param else held) for name, held in pairs])


def _asked(client: Any, claim: TimingClaim | ReflectionClaim, value: str) -> Any:
    """The answer to the claim's request with ``value`` in its parameter,
    sent by the scan's own client. None where it could not be sent."""
    parts = urlsplit(claim.url)
    query, body = parts.query, claim.body
    if claim.method == "POST" and (changed := _with_value(body, claim.param, value)) is not None:
        body = changed
    elif (changed := _with_value(query, claim.param, value)) is not None:
        query = changed
    else:
        return None
    url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))
    headers = {"Content-Type": "application/x-www-form-urlencoded"} if body else None
    try:
        return client.request(claim.method, url, headers, body=body.encode() if body else None)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def _timed(client: Any, claim: TimingClaim, value: str) -> int | None:
    """How long the claim's request takes with ``value`` in its parameter."""
    resp = _asked(client, claim, value)
    return int(resp.elapsed_ms) if resp is not None else None


def _written_back(client: Any, claim: ReflectionClaim) -> tuple[bool | None, str]:
    """Whether the claim's parameter is written back as markup: the request
    sent once by the scan's own client with a marker and the characters that
    end a context — no script — and the answer read, with the page it leads
    to on the same site. (True, where) when the characters came back as they
    were sent; (False, what was seen) when they did not; (None, why) when it
    could not be asked."""
    marker = f"rsrefl{secrets.token_hex(3)}"
    first = _asked(client, claim, reflection.probe(marker))
    if first is None:
        return None, "could not be asked again by the scan's own client"
    answers = [first]
    location = first.headers.get("location", "")
    if 300 <= first.status < 400 and location:
        try:
            target = urljoin(claim.url, location)
            same = urlsplit(target).netloc == urlsplit(claim.url).netloc
        except ValueError:
            target, same = "", False
        if same:
            with contextlib.suppress(EgressDenied, RequestFailed, NonDestructiveViolation):
                answers.append(client.request("GET", target))
    for answer in answers:
        if reflection.worst(reflection.find(answer.text or "", marker)) is not None:
            return True, f"HTTP {answer.status}"
    seen = ", then ".join(f"HTTP {a.status}" for a in answers)
    return False, seen


def reask(client: Any, findings: list[RawFinding]) -> tuple[list[RawFinding], list[str]]:
    """Ask again about each pause ZAP reported: the request it sent, with its
    value and with a plain one, twice each, turn about, by the scan's own
    client. A pause that is there both times stays a finding, and says what
    was seen; one that is not was a slow answer, and is not filed — it is
    named in what is handed back for the run's record. A claim that could
    not be asked again is left as ZAP reported it.

    ZAP goes by time on a host it is loading itself: a page with no database
    behind it was reported as injectable because it answered late once."""
    kept: list[RawFinding] = []
    dropped: list[str] = []
    asked = reflected = 0
    for finding in findings:
        claim = finding.claim
        if isinstance(claim, ReflectionClaim) and reflected < MAX_REFLECTION_CLAIMS:
            # …and about each value ZAP says a page wrote back as markup:
            # where the scan's own marker comes back as it was sent, the
            # finding stays; where it comes back encoded, or not at all, ZAP
            # read something else for it — a header, another parameter's
            # stored value — and it is not filed.
            reflected += 1
            try:
                there, seen = _written_back(client, claim)
            except RequestBudgetExhausted:
                kept.append(finding)
                reflected = MAX_REFLECTION_CLAIMS
                continue
            if there is None:
                finding.evidence = (
                    finding.evidence + f"\n{seen[:1].upper()}{seen[1:]}: as ZAP reported it."
                )[:4000]
                kept.append(finding)
            elif there:
                finding.evidence = (
                    finding.evidence
                    + "\nAsked again by the scan's own client with a marker in place of the "
                    f"script: it came back as it was sent ({seen})."
                )[:4000]
                kept.append(finding)
            else:
                dropped.append(
                    f"{finding.title} at {finding.endpoint} — reported by ZAP as a script "
                    "written back, and not filed: asked again with a marker, the characters "
                    f"that end a context did not come back as they were sent ({seen})"
                )
            continue
        if not isinstance(claim, TimingClaim) or asked >= MAX_TIMING_CLAIMS:
            kept.append(finding)
            continue
        asked += 1
        try:
            times = [
                _timed(client, claim, value) for value in (claim.attack, "1", claim.attack, "1")
            ]
        except RequestBudgetExhausted:
            kept.append(finding)
            asked = MAX_TIMING_CLAIMS  # nothing more can be asked in this run
            continue
        if any(t is None for t in times):
            finding.evidence = (
                finding.evidence + "\nCould not be asked again by the scan's own client: as "
                "ZAP reported it."
            )[:4000]
            kept.append(finding)
            continue
        slow = min(t for t in (times[0], times[2]) if t is not None)
        quick = max(t for t in (times[1], times[3]) if t is not None)
        seen = (
            f"with ZAP's value answered after {times[0]} ms and {times[2]} ms, with a plain "
            f"one after {times[1]} ms and {times[3]} ms"
        )
        if slow >= quick + _PAUSE_MS and slow >= quick * _PAUSE_FACTOR:
            finding.evidence = (
                finding.evidence + f"\nAsked again by the scan's own client: {seen}."
            )[:4000]
            finding.confidence = Confidence.HIGH
            kept.append(finding)
        else:
            dropped.append(
                f"{finding.title} at {finding.endpoint} — reported by ZAP from a pause, and "
                f"not filed: asked again, the request {seen}"
            )
    return kept, dropped


def was_attack(param: str) -> bool:
    """Whether a ZAP finding was found by attacking (an active rule), read
    off what it is filed under: a passive rule's finding is filed under the
    rule ("zap-10038"); an active rule's under the parameter it attacked, or
    — where it attacked none — under its own, active, rule."""
    if not param.startswith("zap-"):
        return True
    return zap_rules.is_active(param[len("zap-") :])


_URLS_FOUND = re.compile(r"found (\d+) URLs?", re.IGNORECASE)


def urls_found(output: str) -> int | None:
    """How many URLs the spider said it found, from ZAP's progress lines."""
    matches = _URLS_FOUND.findall(output)
    return int(matches[-1]) if matches else None


_REQUEST_FAILED = re.compile(r"\brequestor\b.*\b(?:error|failed|unable)\b", re.IGNORECASE)


# ZAP ends a plan by saying once more what went wrong in it: a heading, and
# under it each warning or error it already printed where it happened.
_PLAN_SUMMARY = re.compile(r"^Automation plan (?:warnings|errors):", re.IGNORECASE)


def requests_failed(output: str) -> int:
    """How many of a scoped scan's addresses ZAP said it could not request,
    from its progress lines (one requestor job an address). A failure ZAP
    names where it happened and again in the summary that ends its plan is
    one failure: the summary is counted only where nothing was said before."""
    said, summed, summary = 0, 0, False
    for line in output.splitlines():
        if _PLAN_SUMMARY.match(line):
            summary = True
        elif summary and not line[:1].isspace():
            summary = False
        if not _REQUEST_FAILED.search(line):
            continue
        if summary:
            summed += 1
        else:
            said += 1
    return said or summed


def error_line(output: str) -> str:
    """The line of ZAP's output likeliest to say why a plan failed."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    for line in reversed(lines):
        if re.search(r"error|exception|failed|unable", line, re.IGNORECASE):
            return line[:300]
    return lines[-1][:300] if lines else "no output"
