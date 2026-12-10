"""A newer CVE feed, held against the versions already on record.

A feed that arrives on Tuesday knows of a flaw in a library the app's build of
Monday bundles, or in the server version Monday's scan read off a banner.
Until the next build or the next scan nobody is told. This module tells them:
when the feed in use is one that has not been passed yet, the versions
RiftScope holds are matched against it **with no request to any target and no
file read again** — only what is stored is read.

What is matched, and only where what is stored says it as exactly as the live
check reads it:

  - **the libraries of each mobile app's newest build** (an Android app's:
    the list its analysis kept, ``report["libraries"]``), with the names a
    feed knows each by — kept with the list, or worked out again from the
    library's name and the file that named it where that is certain
    (``apk.components.names_of``). An iOS build's frameworks are not matched:
    its analysis does not match them either (app/ipa/analyzer.py);
  - **the banner of a web target** — the ``server`` and ``x-powered-by``
    headers of the base page as the target's newest scan recorded them
    (``target_facts``), read the way the banner check reads them.

What is *not* matched, because what is stored does not say enough to match
without guessing: a product the catalogue recognised (the fact keeps its name
and version, not the mark that gave the version nor how precise it was), and
the script libraries of a page (their versions are not stored at all).

A new match is a finding, filed exactly as the live check would file it — the
same address, key and weakness, so the next build or scan that sees it
refreshes this very finding — and marked ``feed_matched_at``: it came from the
feed, nobody observed it. The mark is cleared the first time a build, a scan
or a retest sees it (``runner._refresh``). A finding that is already on file,
in whatever status, is not touched: nothing is reopened, closed, downgraded
or re-rated here, a severity a person confirmed stands, a false-positive
decision stands, and a false-positive rule marks a new match as it marks any
new finding (``suppressions.judge_created``, through the one store).

Where it runs: in the housekeeping thread (app/sweeps.py), once a minute, a
slice at a time. An import must not wait for it — a large installation has
thousands of builds — and neither must the other jobs of that minute, so a
tick works for ``BUDGET_SECONDS`` and the next one takes up where it stopped
(``cve_feed_rematches.counts["after"]``). One target is one transaction: its
findings, its one notification and its audit entry are written together or
not at all, so a pass that is interrupted, or made by two processes at once
(the row is locked a target at a time), files and announces nothing twice.

It needs the ``content.updates`` feature; without it the feed is not passed,
and is passed once the licence has it.
"""

from __future__ import annotations

import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import exists, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app import audit, entitlements, notify
from app.apk import checks as apk_checks
from app.apk import components as apk_components
from app.apk import rules as apk_rules
from app.entitlements import Feature
from app.enums import ProjectStatus, TargetType, TestClass
from app.models import ApkAnalysis, CveFeedRematch, Finding, Project, Target, TargetFact
from app.scanning import checks, cve_feed, facts, runner
from app.scanning import products as product_catalogue
from app.scanning import settings as scan_settings
from app.scanning.normalize import NormalizedFinding, RawFinding, normalize

log = logging.getLogger("riftscope.rematch")

# How long one tick of the housekeeping thread works at a pass.
BUDGET_SECONDS = 20.0
# The headers of the base page a scan keeps as facts (runner.execute_scan),
# and how it writes them: "server: nginx/1.18.0", cut at this length.
_FACT_HEADERS = ("server", "x-powered-by")
_FACT_BY = "response header"
_FACT_CUT = 200


@dataclass
class _Inputs:
    """What a pass reads once: the feed, and how the live checks are set."""

    source: cve_feed.ActiveFeed
    feed: cve_feed.CveFeed
    # The APK rules as they apply now, and before the operator's changes.
    rules: dict[str, apk_rules.ApkRule]
    base_rules: dict[str, apk_rules.ApkRule]
    # The headers the banner check reads; empty where that check is off.
    banner_headers: tuple[str, ...]


@dataclass
class _Found:
    """What one target came to."""

    new: list[NormalizedFinding] = field(default_factory=list)
    # Matches that are a finding on file already (left as they are).
    known: int = 0
    builds: int = 0
    banners: int = 0
    # Libraries whose names a feed knows them by could not be told for certain.
    unnamed: int = 0
    # Libraries the analysis counted but did not list.
    unlisted: int = 0
    # CVEs past the number a build's analysis reports one by one.
    capped: int = 0


# The feed of the pass under way, kept between ticks: a feed is a quarter of
# a million records, and a pass is many ticks.
_loaded: tuple[tuple[str, float, int], cve_feed.CveFeed] | None = None


def _feed_of(source: cve_feed.ActiveFeed) -> cve_feed.CveFeed | None:
    global _loaded
    try:
        stat = os.stat(source.path)
    except OSError:
        return None
    key = (source.path, stat.st_mtime, stat.st_size)
    if _loaded is None or _loaded[0] != key:
        feed = cve_feed.load_path(source.path)
        if feed is None:
            return None
        _loaded = (key, feed)
    return _loaded[1]


def forget_feed() -> None:
    """Let go of the feed kept between ticks (a pass has ended; a test)."""
    global _loaded
    _loaded = None


def tick(db: Session, *, budget: float = BUDGET_SECONDS) -> dict[str, Any]:
    """Work at the pass of the feed in use, if it has not been passed: for
    ``budget`` seconds, a target at a time. Returns what this tick did (empty
    where there was nothing to do). Commits as it goes."""
    source = cve_feed.active(db)
    if source is None:
        return {}
    run = db.scalar(select(CveFeedRematch).where(CveFeedRematch.feed_key == source.key))
    if run is not None and run.finished_at is not None:
        return {}
    if not entitlements.current(db).has(Feature.CONTENT_UPDATES):
        return {"skipped": "the edition has no definition updates"}
    feed = _feed_of(source)
    if feed is None:
        return {"skipped": "the feed could not be read"}
    if run is None:
        # Two processes may come here at once: one row, whoever wrote it.
        db.execute(
            pg_insert(CveFeedRematch)
            .values(feed_key=source.key, feed_label=source.label[:200], counts={})
            .on_conflict_do_nothing(index_elements=["feed_key"])
        )
        db.commit()
    run_id = db.scalar(select(CveFeedRematch.id).where(CveFeedRematch.feed_key == source.key))
    if run_id is None:
        return {}
    db.rollback()  # nothing is held between targets

    settings = scan_settings.load(db)
    vendor = apk_rules.vendor_rules(db)[0]
    inputs = _Inputs(
        source=source,
        feed=feed,
        rules=apk_rules.effective(dict(settings.apk_rules), vendor),
        base_rules=apk_rules.base_rules(vendor),
        banner_headers=(
            ()
            if TestClass.BANNER_DISCLOSURE in settings.disabled
            else checks.banner_headers(product_catalogue.load(db))
        ),
    )
    db.rollback()
    done = {"targets": 0, "new": 0}
    until = time.monotonic() + budget
    while True:
        step = _one_target(db, run_id, inputs)
        if step is None:
            break
        done["targets"] += 1
        done["new"] += step
        if time.monotonic() >= until:
            break
    return done


def _next_target(db: Session, after: str | None) -> Target | None:
    """The next target, in id order, that holds something to match: a mobile
    app with a build, or a target with a banner on record. A closed project's
    targets are left alone: its findings are its record."""
    has_build = exists().where(ApkAnalysis.target_id == Target.id)
    has_banner = exists().where(
        TargetFact.target_id == Target.id,
        TargetFact.kind == facts.TECHNOLOGY,
        TargetFact.seen_by == _FACT_BY,
    )
    stmt = (
        select(Target)
        .join(Project, Project.id == Target.project_id)
        .where(Project.status != ProjectStatus.CLOSED, or_(has_build, has_banner))
        .order_by(Target.id)
        .limit(1)
    )
    if after:
        stmt = stmt.where(Target.id > uuid.UUID(after))
    return db.scalar(stmt)


def _one_target(db: Session, run_id: uuid.UUID, inputs: _Inputs) -> int | None:
    """Pass the feed over the next target, in one transaction. Returns how
    many findings that filed, or None when there is no more to do here (the
    pass has ended, or another process is at it). A target that cannot be
    matched is passed over and counted: one must not hold up the rest."""
    target_id: uuid.UUID | None = None
    try:
        run = db.scalar(
            select(CveFeedRematch)
            .where(CveFeedRematch.id == run_id)
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        if run is None or run.finished_at is not None:
            db.rollback()
            return None
        counts = dict(run.counts or {})
        target = _next_target(db, counts.get("after"))
        if target is None:
            run.finished_at = datetime.now(UTC)
            counts.pop("after", None)
            run.counts = counts
            audit.record(
                db,
                action="cve_feed.rematch",
                entity_type="cve_feed",
                entity_id=run.feed_key,
                details={"feed": run.feed_label, "requests_sent": 0, **counts},
            )
            db.commit()
            forget_feed()
            return None
        target_id = target.id
        found = _match(db, target, inputs)
        report = runner.StoreReport()
        new: list[Finding] = []
        if found.new:
            new, _, _ = runner.upsert_findings(
                db,
                project_id=target.project_id,
                target_id=target.id,
                findings=found.new,
                report=report,
            )
            notify.feed_matched(db, target, new, inputs.source.label)
        for name, more in (
            ("targets", 1),
            ("targets_matched", 1 if new else 0),
            ("new", len(new)),
            ("on_file", found.known),
            ("builds", found.builds),
            ("banners", found.banners),
            ("libraries_unnamed", found.unnamed),
            ("libraries_not_listed", found.unlisted),
            ("past_cap", found.capped),
            ("marked_by_rule", report.suppressed),
            ("not_stored", len(report.skipped)),
        ):
            if more:
                counts[name] = int(counts.get(name) or 0) + more
        counts["after"] = str(target.id)
        run.counts = counts
        # The audit log's lock last, as everywhere (runner.upsert_findings).
        for event in report.audit_events:
            audit.record(db, **event)
        if new:
            audit.record(
                db,
                action="cve_feed.matched",
                entity_type="target",
                entity_id=target.id,
                project_id=target.project_id,
                target_id=target.id,
                details={
                    "feed": inputs.source.label,
                    "requests_sent": 0,
                    "new": len(new),
                    "known_exploited": sum(1 for f in new if f.known_exploited),
                    "marked_by_rule": report.suppressed,
                    "finding_ids": [str(f.id) for f in new][:100],
                },
            )
        db.commit()
        return len(new)
    except Exception:
        db.rollback()
        if target_id is None:
            raise
        log.exception("CVE feed pass: target %s could not be matched", target_id)
        run = db.scalar(select(CveFeedRematch).where(CveFeedRematch.id == run_id).with_for_update())
        if run is None:
            return None
        counts = dict(run.counts or {})
        counts["after"] = str(target_id)
        counts["failed"] = int(counts.get("failed") or 0) + 1
        run.counts = counts
        db.commit()
        return 0


def _match(db: Session, target: Target, inputs: _Inputs) -> _Found:
    """What the feed says of what is on record for ``target`` that is not a
    finding yet. Reads only; nothing is sent anywhere."""
    found = _Found()
    raw: list[tuple[RawFinding, str]] = []
    if target.type == TargetType.MOBILE_APP:
        raw = _of_build(db, target, inputs, found)
    elif inputs.banner_headers:
        raw = _of_banner(db, target, inputs, found)
    now = datetime.now(UTC)
    taken: set[uuid.UUID] = set()
    known: dict[tuple, list[tuple[uuid.UUID, str]]] = {}
    seen: set[str] = set()
    for item, basis in raw:
        n = normalize(item, str(target.id))
        if n.fingerprint in seen:
            continue
        seen.add(n.fingerprint)
        # The stored finding this is, as the store itself would find it.
        existing, _moved = runner._find_existing(db, target.id, n, taken, known)
        if existing is not None:
            taken.add(existing.id)
            found.known += 1
            continue
        n.evidence = f"{n.evidence}\n{basis}"
        # From the feed: nobody has seen it, and it says so until somebody does.
        n.extra = {"feed_matched_at": now, "times_seen": 0}
        found.new.append(n)
    return found


def _of_build(
    db: Session, target: Target, inputs: _Inputs, found: _Found
) -> list[tuple[RawFinding, str]]:
    """The newest build's libraries against the feed, as its analysis would
    report them: in the same order, and no more of them one by one."""
    build = db.scalar(
        select(ApkAnalysis)
        .where(ApkAnalysis.target_id == target.id)
        .order_by(ApkAnalysis.created_at.desc())
        .limit(1)
    )
    if build is None or build.platform != "android":
        return []
    rule = inputs.rules.get(apk_rules.rule_id(apk_checks.component_key("x", "CVE-0000-0000")))
    if rule is None or not rule.enabled:
        return []  # the rule is switched off: a build's analysis reports none either
    listed = (build.report or {}).get("libraries")
    if not isinstance(listed, list):
        return []
    found.builds += 1
    total = (build.report or {}).get("library_count")
    if isinstance(total, int) and total > len(listed):
        found.unlisted += total - len(listed)
    basis = (
        f"From the CVE feed ({inputs.source.label}), held against the libraries of the build "
        f"analysed on {build.created_at:%Y-%m-%d}"
        + (f" (version {build.version_name})" if build.version_name else "")
        + ". The file was not read again and nothing was sent anywhere."
    )
    out: list[tuple[RawFinding, str]] = []
    reported = 0
    for entry in listed:
        lib = _library(entry)
        if lib is None:
            found.unnamed += 1
            continue
        for hit in inputs.feed.match_component(lib.names, lib.version, lib.name):
            if reported >= apk_checks.MAX_CVE_FINDINGS:
                found.capped += 1
                continue
            reported += 1
            out.append(
                (
                    apk_checks.component_finding(
                        inputs.rules, inputs.base_rules, build.package, lib, hit
                    ),
                    basis,
                )
            )
    return out


def _library(entry: object) -> apk_components.Library | None:
    """A library as an analysis listed it, with the names a feed knows it by:
    those kept with the list, or worked out again where that is certain."""
    if not isinstance(entry, dict):
        return None
    name, version, source = entry.get("name"), entry.get("version"), entry.get("source")
    if not (isinstance(name, str) and isinstance(version, str) and isinstance(source, str)):
        return None
    kept = entry.get("names")
    names: tuple[str, ...] | None
    if isinstance(kept, list) and kept and all(isinstance(n, str) for n in kept):
        names = tuple(kept)
    else:
        names = apk_components.names_of(name, source)
    if not names:
        return None
    return apk_components.Library(name, version, source, names)


def _of_banner(
    db: Session, target: Target, inputs: _Inputs, found: _Found
) -> list[tuple[RawFinding, str]]:
    """The banner headers of the base page, as the target's newest scan kept
    them, read as the banner check reads them."""
    rows = list(
        db.scalars(
            select(TargetFact)
            .where(TargetFact.target_id == target.id)
            .order_by(TargetFact.last_seen_at.desc())
        )
    )
    if not rows:
        return []
    # A run's facts are stored at one moment: those of the newest run alone
    # say what the target shows now. A header an older run saw may be gone.
    newest = rows[0].last_seen_at
    endpoint = urlsplit(target.base_url).path or "/"
    out: list[tuple[RawFinding, str]] = []
    for fact in rows:
        if (
            fact.last_seen_at != newest
            or fact.kind != facts.TECHNOLOGY
            or fact.seen_by != _FACT_BY
            or fact.place
        ):
            continue
        header, sep, value = fact.value.partition(": ")
        if not sep or header not in _FACT_HEADERS or header not in inputs.banner_headers:
            continue
        if len(fact.value) >= _FACT_CUT:
            continue  # it may have been cut short: not the banner as the check read it
        found.banners += 1
        basis = (
            f"From the CVE feed ({inputs.source.label}), held against the {header} header the "
            f"scan of {fact.last_seen_at:%Y-%m-%d} recorded. Nothing was sent to the target."
        )
        by_heart = checks.builtin_cves(value)
        for (product, _version), hits in checks.banner_versions(value, inputs.feed.match).items():
            if all(h.cve in by_heart for h in hits):
                continue  # known without any feed: the scan's own business
            finding = checks.banner_finding(header, value, endpoint, product, hits)
            finding.test_class = TestClass.BANNER_DISCLOSURE.value
            out.append((finding, basis))
    return out
