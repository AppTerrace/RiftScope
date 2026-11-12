"""Targeted retest: re-run only the check behind one finding.

Like a scan, a retest sends traffic, so it runs through the same egress policy
and kill switch, and only against a gate-cleared target. It reproduces the
finding's check at its endpoint and compares by fingerprint: still present ->
REOPENED, gone -> CLOSED (verified fixed).
"""

from __future__ import annotations

import threading
from dataclasses import replace
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from app.enums import BASELINE_TEST_CLASSES, FindingStatus, TestClass
from app.models import Finding, Project, Target
from app.scanning import checks, cve_feed, header_rules, killswitch, target_settings, wordlists
from app.scanning import settings as scan_settings
from app.scanning.normalize import NormalizedFinding, normalize
from app.scanning.ratelimit import RateLimiter
from app.scanning.runner import _build_auth_session, build_context
from app.scanning.transport import TLS_LEGACY_VERSIONS, ScanHalted, ScopedHttpClient

_BASELINE_VALUES = {t.value for t in BASELINE_TEST_CLASSES}


def is_retestable(finding: Finding) -> bool:
    """Only engine findings from a baseline check can be auto-retested."""
    return bool(finding.test_class) and finding.test_class in _BASELINE_VALUES


class RetestInconclusive(Exception):
    """The retest could not reach the target, so it proves nothing either way."""


def retest_finding(db, finding: Finding) -> bool:
    """Re-run the finding's check and report whether it still reproduces.

    Raises :class:`RetestInconclusive` when the check did not reproduce the
    finding but some of its probes got no answer: an unreachable target is not
    a fixed one."""
    target = db.get(Target, finding.target_id)
    project = db.get(Project, finding.project_id)
    if target is None or project is None:
        raise RuntimeError("finding references a missing target or project")

    ctx = build_context(target, project)
    # A finding behind the login only reproduces with the session applied.
    auth_session = _build_auth_session(target)
    cfg = scan_settings.load(db)
    # The target's own scan settings bind a retest as they bind a scan: its
    # rate ceiling, excluded paths, extra headers and certificate acceptance.
    tsettings = target_settings.load(target)
    client = ScopedHttpClient(
        ctx,
        rate_limiter=RateLimiter(tsettings.cap_rate(cfg.rate_active)),
        halt_check=killswitch.is_halted,
        auth=auth_session,
        timeout=cfg.request_timeout_seconds,
        user_agent=cfg.user_agent,
        **tsettings.client_options(),
    )
    if auth_session is not None:
        client.prepare()
    tc = TestClass(finding.test_class)

    # The same probe lists and header rules the scans use. With the built-in
    # defaults instead, a finding from an operator-added path or an edited rule
    # could never reproduce and would be closed as "fixed" while still present.
    feed = cve_feed.load_active(db)
    check_ctx = checks.CheckContext(
        wordlists=wordlists.load(db),
        header_rules=header_rules.load(db),
        cve_matcher=feed.match if feed is not None else None,
        authenticated=auth_session is not None,
        cve_feed=feed,
    )

    # A parameter probe reproduces only if it asks about the finding's own
    # parameter — which a crawl may have discovered, so the probe lists do not
    # have it — and it stops at the first parameter that hits. Ask for this one
    # first; without that, a still-present finding would be closed as fixed.
    if tc in (TestClass.INPUT_REFLECTION, TestClass.OPEN_REDIRECT) and finding.param:
        try:
            name = wordlists.clean_value(wordlists.REFLECTION_PARAM, finding.param)
        except ValueError:
            name = ""
        if name:
            wl = check_ctx.wordlists
            check_ctx = replace(
                check_ctx,
                wordlists=replace(
                    wl,
                    reflection_params=(name, *(p for p in wl.reflection_params if p != name)),
                    redirect_params=(name, *(p for p in wl.redirect_params if p != name)),
                ),
            )

    # Re-run the check at the base URL and, for a concrete path, at that path too
    # (host-wide checks probe fixed paths, so once is the whole check). A
    # finding's endpoint is the path of the URL it was seen at — the target's
    # own base path included — so it goes on the origin, not after the base URL:
    # "/app/settings" on https://host/app is not "/app/app/settings".
    urls = [target.base_url]
    ep = finding.endpoint
    if tc not in checks.HOST_LEVEL_CHECKS and ep.startswith("/") and ep != "/":
        base = urlsplit(target.base_url)
        at_path = urlunsplit((base.scheme, base.netloc, ep, "", ""))
        if at_path.rstrip("/") != target.base_url.rstrip("/"):
            urls.append(at_path)

    seen: list[NormalizedFinding] = []
    for url in urls:
        for raw in checks.iter_check(tc, client, url, check_ctx):
            seen.append(normalize(raw, str(target.id)))
    if any(_is_the_finding(tc, n, finding) for n in seen):
        return True
    # Refused by policy or an excluded path, or no answer from the target: either
    # way the check could not look. (A TLS probe the server refused IS an answer;
    # so is silence where the check asks whether anything listens at all, and a
    # legacy TLS version this host cannot offer was never going to be one.)
    silence_ok = tc in checks.SILENCE_IS_AN_ANSWER
    unanswered = [
        r
        for r in client.records
        if not r.got_answer and not (r.allowed and (silence_ok or r.method in TLS_LEGACY_VERSIONS))
    ]
    if unanswered or not client.records:
        why = "; ".join(unanswered[0].reasons)[:200] if unanswered else "no request was sent"
        raise RetestInconclusive(
            f"{len(unanswered)} of {len(client.records)} retest request(s) got no response ({why})"
        )
    if check_ctx.gaps:
        # Answered, but with nothing the check could read (a handshake refused
        # before any certificate was shown).
        raise RetestInconclusive(check_ctx.gaps[0][:300])
    return False


def _is_the_finding(tc: TestClass, seen: NormalizedFinding, finding: Finding) -> bool:
    """Whether what the check reported now is the finding being retested."""
    if seen.fingerprint == finding.fingerprint:
        return True
    # A header rule's CWE is operator-editable and part of the fingerprint.
    # Edited since the finding was filed, the same missing header comes back
    # under another fingerprint — and would be closed as fixed while it is still
    # missing. One header on one page is the same finding (as a scan treats it,
    # see runner._find_existing).
    return (
        tc == TestClass.SECURITY_HEADERS
        and seen.endpoint == finding.endpoint
        and seen.param == finding.param
    )


def launch_retest(finding_id, prior_status: FindingStatus, sessionmaker, on_done=None):
    """Run a retest in the background. Sets REOPENED/CLOSED, or reverts on halt."""

    def _job() -> None:
        reproduced: bool | None = None
        with sessionmaker() as db:
            finding = db.get(Finding, finding_id)
            if finding is None or finding.status != FindingStatus.RETEST:
                return
            try:
                reproduced = retest_finding(db, finding)
            except (ScanHalted, Exception):  # noqa: BLE001 — never crash the worker
                # Inconclusive: revert to where it was, leave retest result unset.
                finding.status = prior_status
                db.commit()
                if on_done is not None:
                    on_done(finding_id, None)
                return
            now = datetime.now(UTC)
            finding.last_retest_at = now
            finding.retest_reproduced = reproduced
            finding.status = FindingStatus.REOPENED if reproduced else FindingStatus.CLOSED
            if reproduced:
                finding.times_seen += 1
                finding.last_seen_at = now
            db.commit()
        if on_done is not None:
            on_done(finding_id, reproduced)

    thread = threading.Thread(target=_job, daemon=True)
    thread.start()
    return thread
