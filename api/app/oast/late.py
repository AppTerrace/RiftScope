"""Callbacks that arrive after their run has ended.

A run waits a few seconds for the addresses it handed over to be called back
(``RS_OAST_GRACE_SECONDS``). What a server fetches from a queue, on a
schedule, or when somebody opens the record that holds the address comes
later than that — minutes, or days. The callback is still written down by the
listener, and what its token was for is kept as long as callbacks are
(``oob_probes``, app/oast/store.py). This pass, run once a minute with the
other housekeeping (app/sweeps.py), puts the two together:

  - a callback for a token whose run has ended, and that says more than was
    already reported for it, is **filed**: as a new finding at the place the
    address was handed over, or — where a finding is already there, such as
    the lead a lookup of the name left — by raising that one. The evidence
    says that the callback came after the run, when, and from what address;
  - a callback for a token nobody has a record of (it is older than records
    are kept, or was planted before they were) is **counted** and files
    nothing;
  - a callback of a run that is still going is left for the run to read.

Filing here respects what a run's own store respects, because it is the same
store (``runner.upsert_findings``): the finding's fingerprint, so that one
weakness is one finding however often it calls back; the false-positive
rules; a person's triage. And nothing is filed for a target that is gone or
a project that is closed.

What a late callback is worth is what it would have been worth in the run: a
request is a finding, a lookup of the name alone a lead (app/oast/dns.py). A
request is said to come from the target itself only where it comes from an
address the run saw the target answer from. One exception: an address a
*model's* request carried (app/scanning/composed.py) is never filed above a
lead here — what the model claimed the request would show was judged by the
run's oracle, and that judgement is not kept.

Nothing is sent to anybody by this pass.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app import audit
from app.enums import TERMINAL_SCAN_STATUSES, Confidence, ProjectStatus, TestClass
from app.models import Finding, OobHit, OobProbe, Project, Scan, Target
from app.oast import store
from app.oast.session import Planted
from app.scanning.normalize import RawFinding, normalize

log = logging.getLogger("riftscope.oast")

# Hits looked at in one pass; the rest wait a minute.
MAX_HITS_A_PASS = 2000
# A token that no scan owns (a retest planted it): the pass's once the
# retest has had this long to read it itself.
UNOWNED_AFTER = timedelta(minutes=5)
_CONFIDENCE_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


def _run_over(db: Session, probe: OobProbe, now: datetime) -> bool:
    """Whether the run that planted ``probe`` can no longer read its
    callbacks itself."""
    if probe.scan_id is not None:
        scan = db.get(Scan, probe.scan_id)
        if scan is not None:
            return scan.status in TERMINAL_SCAN_STATUSES
    return now - probe.sent_at > UNOWNED_AFTER


def _finding(probe: OobProbe, hits: list[store.Hit]) -> RawFinding:
    """The finding a run would have filed for these callbacks, with what is
    different about them said in its evidence."""
    from app.scanning import active_probes, composed, graphql_mutations
    from app.scanning.checks import _INPUT_TESTS_OWN

    planted = Planted(
        probe.token, "", probe.endpoint, probe.param, probe.sent, probe.sent_at, probe.owner
    )
    requests = [h for h in hits if h.kind != store.DNS]
    first = (requests or hits)[0]
    late = (
        " This callback came after the run that sent the probe had ended: the probe was sent "
        f"at {probe.sent_at:%Y-%m-%d %H:%M:%S} UTC and the callback arrived at "
        f"{first.received_at:%Y-%m-%d %H:%M:%S} UTC from "
        f"{first.remote_addr or 'an unknown address'}."
    )
    ips = {str(ip) for ip in probe.target_ips or []}
    if probe.owner == graphql_mutations.OOB_OWNER and probe.param.startswith(
        graphql_mutations.PARAM_PREFIX
    ):
        rf = graphql_mutations.fetch_finding(planted, hits, ips, late=late)
        rf.test_class = TestClass.GRAPHQL.value
        return rf
    # Whose probe it was: the stage the finding is filed under, and the check
    # of that stage it names (app/scanning/check_registry.yaml).
    if probe.owner == _INPUT_TESTS_OWN:
        stage = TestClass.INPUT_VALIDATION.value
    elif probe.owner == composed.FAMILY:
        stage = composed.FAMILY
    else:
        stage = TestClass.OUT_OF_BAND.value
    rf = active_probes._oob_finding(planted, hits, ips, late=late, stage=stage)
    if probe.owner == _INPUT_TESTS_OWN:
        rf.test_class = TestClass.INPUT_VALIDATION.value
    elif probe.owner == composed.FAMILY:
        rf.test_class = composed.FAMILY
        if rf.confidence == Confidence.HIGH:
            rf.confidence = Confidence.MEDIUM
        rf.description += (
            " The request that carried the address was written by a model and sent by the "
            "engine; what it was meant to show was judged during the run, and this callback "
            "came after it."
        )
    else:
        rf.test_class = TestClass.OUT_OF_BAND.value
    return rf


def sweep(db: Session) -> dict[str, int]:
    """File the callbacks that arrived for runs that have ended. Returns what
    it did: findings ``filed``, findings ``raised`` (one already there took
    the callback), callbacks for ``unknown`` tokens, and tokens ``held``
    because their target is gone or their project is closed. Commits."""
    from app.scanning import runner

    out = {"filed": 0, "raised": 0, "unknown": 0, "held": 0}
    fresh = db.scalars(
        select(OobHit).where(OobHit.checked.is_(False)).order_by(OobHit.id).limit(MAX_HITS_A_PASS)
    ).all()
    if not fresh:
        return out
    by_token: dict[str, list[int]] = {}
    for row in fresh:
        by_token.setdefault(row.token, []).append(row.id)
    known = set(db.scalars(select(OobProbe.token).where(OobProbe.token.in_(list(by_token)))))
    now: datetime = db.execute(select(func.now())).scalar_one()
    db.rollback()  # nothing is held between tokens

    def done(ids: list[int]) -> None:
        db.execute(update(OobHit).where(OobHit.id.in_(ids)).values(checked=True))

    for token, ids in by_token.items():
        try:
            if token not in known:
                # Nobody knows what it was for: counted, and nothing filed.
                out["unknown"] += len(ids)
                done(ids)
                db.commit()
                continue
            # One pass at a time for one token: another process's waits here,
            # and then finds the token filed.
            probe = db.execute(
                select(OobProbe)
                .where(OobProbe.token == token)
                .with_for_update()
                .execution_options(populate_existing=True)
            ).scalar_one_or_none()
            if probe is None or not _run_over(db, probe, now):
                db.rollback()
                continue
            hits = store.hits_for(db, [token]).get(token, [])
            best = store.HTTP if any(h.kind != store.DNS for h in hits) else store.DNS
            if not hits or store.RANK[best] <= store.RANK.get(probe.filed, 0):
                done(ids)  # the run reported it, or an earlier pass filed it
                db.commit()
                continue
            target = db.get(Target, probe.target_id)
            project = db.get(Project, target.project_id) if target is not None else None
            if target is None or project is None or project.status == ProjectStatus.CLOSED:
                out["held"] += 1
                done(ids)
                db.commit()
                continue
            n = normalize(_finding(probe, hits), str(target.id))
            was = db.execute(
                select(Finding.id, Finding.confidence, Finding.last_scan_id).where(
                    Finding.target_id == target.id, Finding.fingerprint == n.fingerprint
                )
            ).first()
            # The scan that sent the probe is the finding's — unless a later
            # scan has seen the finding since, which stays its last.
            later = False
            if was is not None and probe.scan_id is not None and was.last_scan_id is not None:
                begun = dict(
                    db.execute(
                        select(Scan.id, Scan.created_at).where(
                            Scan.id.in_([was.last_scan_id, probe.scan_id])
                        )
                    ).all()
                )
                mine, last = begun.get(probe.scan_id), begun.get(was.last_scan_id)
                later = mine is not None and last is not None and last > mine
            new, _reopened, hit = runner.upsert_findings(
                db,
                project_id=target.project_id,
                target_id=target.id,
                findings=[n],
                scan_id=None if later else probe.scan_id,
            )
            probe.filed = best
            done(ids)
            db.flush()
            finding = hit[0]
            raised = not new and (
                was is None
                or _CONFIDENCE_RANK.get(finding.confidence, 0) > _CONFIDENCE_RANK.get(was[1], 0)
            )
            out["filed" if new else "raised"] += 1 if new or raised else 0
            audit.record(
                db,
                action="finding.late_callback",
                entity_type="finding",
                entity_id=finding.id,
                project_id=target.project_id,
                target_id=target.id,
                details={
                    "kind": best,
                    "scan_id": str(probe.scan_id) if probe.scan_id else None,
                    "new": bool(new),
                    "sent_at": probe.sent_at.isoformat(),
                    "callbacks": len(hits),
                },
            )
            db.commit()
        except Exception:
            # One token must not cost the others their turn; it is tried
            # again in a minute.
            db.rollback()
            log.exception("a late callback could not be filed")
    return out
