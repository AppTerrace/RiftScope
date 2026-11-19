"""Retest of a Nuclei finding: run its one template again, and keep what was
sent and answered.

A Nuclei finding says "the template matched". Whether that is a weakness is
for a person to say, and what a person needs for that is the request and the
answer — which a scan does not keep (a result with them can be megabytes, and
they hold the session). A retest of one finding can: it is one template at the
addresses the finding's scan gave Nuclei, a handful of requests.

It runs as a scan's Nuclei stage runs, and is held to the same things: the
template comes from the library as it is now and passes the same screen
(app/scanning/nuclei_screen.py), every request goes through the scope proxy,
the target's own settings (rate ceiling, excluded paths, extra headers) and
its session apply. It never carries the destructive authorization: a template
that needs it is not run, and the retest says so.

"Gone" is a claim here as it is for a built-in check (app/scanning/retest.py):

  - the template has to have run — still in the library, let through by the
    screen, loaded by Nuclei, its requests delivered;
  - and the target has to have answered it. Nuclei is asked to report a
    template that did not match too (``-matcher-status``), with the answer it
    got: 429 or 5xx, or 401/403 to a retest that was signed in, says nothing
    about the finding, and neither does no answer at all.

Otherwise the retest is inconclusive (:class:`CouldNotLook`).

What it saw is its **proof**: the request and the answer, with credentials
masked, for the finding (``Finding.retest_evidence``).
"""

from __future__ import annotations

import os
import tempfile
import uuid
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import yaml
from sqlalchemy.orm import Session

from app import redaction, workdirs
from app.enums import ScanEngine, TestClass
from app.models import Finding, Scan, Target
from app.scanning import engines, nuclei, nuclei_screen
from app.scanning.normalize import NormalizedFinding, normalize, storable
from app.scanning.policy import EgressContext, scope_ports
from app.scanning.proxy_thread import ProxyThread
from app.scanning.transport import ScanHalted, _merge_headers

# One template at a few addresses: minutes would be a run gone wrong.
TIME_LIMIT = 180
# The target's own address, and at most this many of the approved function
# addresses the finding's scan gave Nuclei beside it.
MAX_EXTRA_ADDRESSES = 3
# How much of a request and of an answer is kept as proof.
PROOF_REQUEST = 1500
PROOF_RESPONSE = 4000
PROOF_MAX = 7000

# Headers whose value is a credential whoever sends it. The headers this
# retest gave Nuclei itself (the session's, the target's extra ones) are
# masked by name as well.
_SECRET_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"}
)
_REFUSED = frozenset({401, 403})


class CouldNotLook(Exception):
    """The template did not match, and the run cannot say it looked. Carries
    what it did see (``proof``, may be empty) and what it sent."""

    def __init__(self, reason: str, outcome: Outcome | None = None) -> None:
        super().__init__(reason)
        self.outcome = outcome or Outcome(False)


@dataclass
class Outcome:
    """What a retest of a Nuclei finding found, and what it sent."""

    reproduced: bool
    proof: str = ""
    requests: int = 0
    refused: int = 0
    statuses: dict[str, int] = field(default_factory=dict)
    asked: list[str] = field(default_factory=list)


def template_of(finding: Finding) -> str:
    """The id of the template behind a Nuclei finding ("" when it names none):
    its ``param`` is ``template-id`` or ``template-id:matcher``."""
    return (finding.param or "").split(":", 1)[0].strip()


def is_retestable(finding: Finding) -> bool:
    return finding.test_class == TestClass.NUCLEI.value and bool(template_of(finding))


# ── What Nuclei is given ─────────────────────────────────────────────────────


def _lies_under(endpoint: str, path: str) -> bool:
    base = path.rstrip("/")
    return not base or endpoint == base or endpoint.startswith(base + "/")


def addresses(
    db: Session, finding: Finding, target: Target, excluded: tuple[str, ...]
) -> list[str]:
    """The addresses the template is run at: the target's own, as in every
    scan, and those approved function addresses of the scans that saw the
    finding under which its path lies. A template writes its own path after
    the address it is given, so the address a result *matched at* is not one
    to run it at again."""
    from app.scanning.runner import engine_urls

    extra: list[str] = []
    seen: set[uuid.UUID] = set()
    for scan_id in (finding.last_scan_id, finding.first_scan_id):
        if scan_id is None or scan_id in seen:
            continue
        seen.add(scan_id)
        scan = db.get(Scan, scan_id)
        scoped = (scan.plan or {}).get("scoped_endpoints", []) if scan is not None else []
        if isinstance(scoped, list):
            extra += engine_urls(target.base_url, scoped, excluded)
    under = [
        u for u in dict.fromkeys(extra) if _lies_under(finding.endpoint, urlsplit(u).path or "/")
    ]
    # The nearest first: the longest path the finding's own lies under.
    under.sort(key=lambda u: len(urlsplit(u).path), reverse=True)
    return [target.base_url, *under[:MAX_EXTRA_ADDRESSES]]


def _held_back(template: str, why: str) -> str:
    if not why:
        return (
            f"the template {template} is no longer in the template library, so nothing "
            "would look for the finding; verify it by hand, or put the template back and retest"
        )
    return (
        f"the template {template} is not run by a retest: it is among the templates that "
        f"{why}. A retest never carries the destructive authorization; verify it by hand"
    )


# ── The proof ────────────────────────────────────────────────────────────────


def _needles(template: bytes) -> list[str]:
    """The words the template's matchers look for, to show the part of an
    answer that holds one. Best effort: a template that cannot be read this
    way has none."""
    try:
        doc = yaml.safe_load(template.decode("utf-8"))
    except Exception:
        return []
    out: list[str] = []
    blocks = doc.get("http") or doc.get("requests") if isinstance(doc, dict) else None
    for block in blocks if isinstance(blocks, list) else []:
        matchers = block.get("matchers") if isinstance(block, dict) else None
        for matcher in matchers if isinstance(matchers, list) else []:
            words = matcher.get("words") if isinstance(matcher, dict) else None
            if isinstance(words, list):
                out += [w for w in words if isinstance(w, str) and len(w) >= 3]
    return out[:40]


def _split(message: str) -> tuple[str, str]:
    """(head, body) of an HTTP message as Nuclei prints it."""
    text = message.replace("\r\n", "\n")
    head, sep, body = text.partition("\n\n")
    return (head, body) if sep else (text, "")


def _mask_headers(head: str, names: frozenset[str]) -> str:
    out: list[str] = []
    for line in head.split("\n"):
        name, sep, _value = line.partition(":")
        if sep and name.strip().lower() in names:
            line = f"{name}: [REDACTED:credential]"
        out.append(line)
    return "\n".join(out)


def _excerpt(body: str, most: int, needles: list[str]) -> str:
    """``body`` cut to ``most`` characters: from its start, or — when a word
    the template looks for first shows further in — around that word."""
    if len(body) <= most:
        return body
    lowered = body.lower()
    at = min((i for i in (lowered.find(n.lower()) for n in needles) if i >= 0), default=-1)
    if at < most - 200:
        return body[:most] + "\n…[cut]"
    start = max(0, at - most // 3)
    return "…[cut]\n" + body[start : start + most] + "\n…[cut]"


def proof_of(
    said: str,
    exchange: engines.Exchange | None,
    *,
    sent_headers: dict[str, str] | None = None,
    scrub: Callable[[str], str] | None = None,
    needles: list[str] | None = None,
) -> str:
    """What the retest saw, as text for the finding: one line that says it,
    then the request and the answer with every credential masked — the
    headers that carry one by name, the session's secrets wherever they show,
    and whatever the evidence rules (app/redaction.py) know as a secret."""
    parts = [said]
    if exchange is not None and (exchange.request or exchange.response):
        names = _SECRET_HEADERS | {n.strip().lower() for n in (sent_headers or {})} - {"user-agent"}
        if exchange.request:
            head, body = _split(exchange.request)
            request = _mask_headers(head, names) + (f"\n\n{body}" if body.strip() else "")
            parts.append("— Request —\n" + request[:PROOF_REQUEST])
        if exchange.response:
            head, body = _split(exchange.response)
            answer = _mask_headers(head, names)[:1500]
            if body:
                answer += "\n\n" + _excerpt(body, PROOF_RESPONSE - len(answer), needles or [])
            parts.append("— Response —\n" + answer)
    text = storable("\n\n".join(parts))
    if scrub is not None:
        text = scrub(text)
    text = redaction.redact(text, skip=redaction.EVIDENCE_SKIP).text
    return text if len(text) <= PROOF_MAX else text[:PROOF_MAX] + "\n…[truncated]"


# ── The run ──────────────────────────────────────────────────────────────────


def _is_the_finding(seen: NormalizedFinding, finding: Finding) -> bool:
    """Whether what the template reported now is the finding being retested:
    the same fingerprint, or — as a scan recognises a finding it has on file
    (runner._find_existing) — the same template and matcher at the same place,
    however the address is spelled this time."""
    from app.scanning.runner import _place

    if seen.fingerprint == finding.fingerprint:
        return True
    return seen.param == finding.param and _place(seen.engine, seen.endpoint) == _place(
        seen.engine, finding.endpoint
    )


def _unavailable(status: int) -> bool:
    return status == 429 or status >= 500


def _could_not_look(
    result: engines.EngineResult,
    own: list[engines.Exchange],
    denials: list[str],
    unreachable: int,
    authenticated: bool,
) -> str:
    """Why a run in which the template did not match does not show the
    finding gone ("" = it does)."""
    if not result.available:
        return result.detail or "Nuclei is not available on this host"
    if result.timed_out:
        return "Nuclei was stopped at the retest's time limit before it had finished"
    if not result.template_ids:
        return result.detail or result.held_back or "the template was not handed to Nuclei"
    if any(result.detail.startswith(m) for m in ("nuclei exited", "nuclei failed", "not run")):
        return result.detail[:300]
    if result.incomplete:
        return result.incomplete[:300]
    if denials:
        return f"the scope proxy refused {len(denials)} of its requests ({denials[0][:160]})"
    if unreachable:
        return f"{unreachable} of its requests could not be delivered to the target"
    if not result.requests:
        return "Nuclei sent no request, so nothing was looked at"
    if result.errors and result.errors * 2 >= result.requests:
        return f"{result.errors} of its {result.requests} requests failed"
    statuses = [e.status for e in own if e.status is not None]
    if not statuses:
        return (
            "Nuclei did not report what the target answered, so a template that did not "
            "match cannot be told from one that got no answer"
        )
    if all(_unavailable(s) for s in statuses):
        return (
            f"the target answered HTTP {statuses[0]}: it is refusing requests or is down, "
            "which says nothing about the finding"
        )
    if authenticated and all(s in _REFUSED or _unavailable(s) for s in statuses):
        return (
            f"the target answered HTTP {statuses[0]} although the retest was signed in: "
            "its stored credentials may have expired"
        )
    return ""


def run(
    db: Session,
    finding: Finding,
    target: Target,
    ctx: EgressContext,
    *,
    auth: Any | None = None,
    prepare: Callable[[], None] | None = None,
    extra_headers: dict[str, str] | None = None,
    excluded_paths: tuple[str, ...] = (),
    rate_limit: int | None = None,
    request_timeout: float | None = None,
    user_agent: str | None = None,
    halt_check: Callable[[], bool] | None = None,
    release: Callable[[], None] | None = None,
) -> Outcome:
    """Run the finding's template again and say whether it still matches where
    the finding is.

    ``auth`` is the target's session (None = anonymous) and ``prepare`` signs
    it in; ``release`` is called once everything has been read from ``db`` and
    before anything is sent. Raises :class:`CouldNotLook` when the template
    did not match and the run cannot say it looked, and
    :class:`~app.scanning.transport.ScanHalted` when it was stopped."""
    template = template_of(finding)
    if not template:
        raise CouldNotLook("the finding does not name the template that reported it")
    engine = engines.ENGINES[ScanEngine.NUCLEI]
    if not isinstance(engine, engines.NucleiEngine) or not engine.is_available():
        raise CouldNotLook("Nuclei is not installed on this host")
    library = nuclei.resolve_templates_dir(db)
    if not library:
        raise CouldNotLook("no Nuclei templates are installed, so the template cannot be run")
    base = urlsplit(target.base_url)
    data, why = nuclei_screen.find(
        library,
        template,
        ports=scope_ports(target.base_url),
        host=base.hostname,
        base_path=base.path,
        excluded_paths=tuple(excluded_paths),
    )
    if data is None:
        raise CouldNotLook(_held_back(template, why))
    asked = addresses(db, finding, target, tuple(excluded_paths))
    target_id, wanted = str(target.id), finding
    if release is not None:
        release()

    if prepare is not None:
        prepare()
    headers = (
        _merge_headers(extra_headers or {}, auth.engine_headers() if auth is not None else None)
        or None
    )
    with tempfile.TemporaryDirectory(prefix=workdirs.prefix("nuclei")) as only:
        with open(os.path.join(only, "template.yaml"), "xb") as fh:
            fh.write(data)
        with ProxyThread(ctx, halt_check=halt_check, excluded_paths=tuple(excluded_paths)) as proxy:
            result = engine.run(
                asked[0],
                proxy.proxy_url,
                templates_dir=only,
                timeout=TIME_LIMIT,
                halt_check=halt_check,
                auth_headers=headers,
                rate_limit=rate_limit,
                urls=asked[1:],
                excluded_paths=tuple(excluded_paths),
                user_agent=user_agent,
                request_timeout=request_timeout,
                raw=True,
            )
            denials = list(proxy.denials)
            unreachable = int(getattr(proxy, "unreachable", 0) or 0)
    if result.detail == "stopped by the kill switch" or (halt_check is not None and halt_check()):
        raise ScanHalted("Scanning halted", requests_made=result.requests or 0)

    own = [e for e in result.exchanges if e.template.split(":", 1)[0] == template]
    scrub = auth.scrubber() if auth is not None else None
    needles = _needles(data)
    outcome = Outcome(
        False,
        requests=result.requests or 0,
        refused=len(denials),
        statuses=dict(
            sorted(Counter(str(e.status) if e.status else "no answer" for e in own).items())
        ),
        asked=[u[:300] for u in asked],
    )

    def proof(said: str, exchange: engines.Exchange | None) -> str:
        return proof_of(said, exchange, sent_headers=headers, scrub=scrub, needles=needles)

    seen: list[NormalizedFinding] = []
    for raw in result.findings:
        raw.test_class = TestClass.NUCLEI.value
        seen.append(normalize(raw, target_id))
    if any(_is_the_finding(n, wanted) for n in seen):
        matched = [e for e in own if e.matched]
        here = [
            e
            for e in matched
            if e.template == wanted.param and engines._path_of(e.matched_at) == wanted.endpoint
        ]
        shown = next(iter(here or matched), None)
        at = shown.matched_at if shown is not None and shown.matched_at else wanted.endpoint
        outcome.reproduced = True
        outcome.proof = proof(f"The Nuclei template {template} matched again at {at}.", shown)
        return outcome

    misses = [e for e in own if not e.matched]
    last = next(reversed(misses or own), None)
    answered = f" The last answer was HTTP {last.status}." if last and last.status else ""
    elsewhere = sorted({n.endpoint for n in seen if n.param == wanted.param})
    if elsewhere:
        # It matched, but not where this finding is: another finding's news.
        answered = f" It matched at {', '.join(elsewhere[:3])} instead."
        last = next((e for e in own if e.matched), last)
    if why := _could_not_look(result, own, denials, unreachable, auth is not None):
        outcome.proof = proof(f"The retest gave no verdict: {why}.", last) if last else ""
        raise CouldNotLook(why, outcome)
    outcome.proof = proof(
        f"The Nuclei template {template} did not match at {wanted.endpoint}.{answered}", last
    )
    return outcome
