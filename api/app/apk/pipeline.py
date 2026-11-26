"""The deep analysis of an APK: the stages that take minutes, run as a job.

Uploading an APK runs the built-in checks at once (app/apk/analyzer.py): they
take seconds, say what the app is, and give the first findings. What follows
them does not fit in a request, so it is a job on the executor that also runs
scans — the API process itself, or ``python -m app.worker``:

  1. **mobsf** — the APK is sent to MobSF over its REST API and its report is
     read (app/apk/mobsf.py);
  2. **decompile** — jadx and apktool decompile it; the code worth reading is
     chosen and kept, and the paths of its API client are collected
     (app/apk/decompile.py);
  3. **ai_review** — that code is handed to the AI layer, which *proposes*
     findings for a person to approve (app/ai/agents/apk_review.py).

Each stage is optional and independent. One that is not configured or not
installed is recorded as ``unavailable`` with the reason, one that fails is
recorded as ``failed``, and the others still run. Every stage writes its state
to the analysis as it goes, so the page shows where a job is.

The job needs the file, so the APK is kept — under ``RS_OFFLINE_DATA_DIR``,
which an external worker shares with the API — from the upload until the job
ends, and deleted then whatever came of it. Nothing here installs or runs the
app, and nothing sends traffic to a target: like the built-in analysis, it is
not behind the scan gate or the kill switch.
"""

from __future__ import annotations

import contextlib
import logging
import os
import secrets
import shutil
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker, undefer

from app import audit
from app.ai import settings as ai_settings
from app.ai.providers import AiConfigError, AiMode, current_mode
from app.ai.types import AgentKind
from app.apk import decompile, mobsf
from app.apk import rules as apk_rules
from app.apk import service as apk_service
from app.config import get_settings
from app.ipa import analyzer as ipa_engine
from app.models import ApkAnalysis, Finding, User

log = logging.getLogger("riftscope.apk.pipeline")

MOBSF, DECOMPILE, AI_REVIEW = "mobsf", "decompile", "ai_review"
STAGES = (MOBSF, DECOMPILE, AI_REVIEW)

# Stage states.
QUEUED, RUNNING, DONE, FAILED = "queued", "running", "done", "failed"
UNAVAILABLE = "unavailable"  # not configured or not installed here
SKIPPED = "skipped"  # could run, but had nothing to do or was not allowed to

# One deep analysis at a time per executor: a decompiler takes gigabytes.
MAX_PARALLEL = 1
# A job that was running when its executor died is started once more; one that
# takes its executor down again is given up rather than tried for ever.
MAX_ATTEMPTS = 2

SessionFactory = sessionmaker[Session]

_ACTIVE: set[uuid.UUID] = set()
_THREADS: set[threading.Thread] = set()
_LOCK = threading.Lock()


def jobs_dir() -> str:
    # Absolute: the decompilers run with another working directory, and were
    # handed a path that did not exist from there when this was relative (the
    # default outside the container images).
    path = os.path.abspath(os.path.join(get_settings().offline_data_dir, "apk-jobs"))
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def job_path(analysis_id: uuid.UUID) -> str:
    return os.path.join(jobs_dir(), f"{analysis_id}.apk")


# ── What can run here ────────────────────────────────────────────────────────


IOS = "ios"


def review_policy(platform: str = "android", db: Session | None = None) -> tuple[str, str]:
    """(state, why) for the AI review of an upload: ``queued`` when it runs by
    itself, else why it does not. With a session, the mode is the one an
    administrator saved (app/ai/settings.py); without, the environment's."""
    settings = get_settings()
    try:
        mode = current_mode(ai_settings.effective(db, settings) if db is not None else settings)
    except AiConfigError as e:
        return UNAVAILABLE, f"The AI layer is misconfigured: {e}"
    if mode == AiMode.DISABLED:
        return UNAVAILABLE, "The AI layer is disabled"
    if mode == AiMode.ANTHROPIC and not settings.apk_review_hosted:
        # A hosted model is another party. Code does not go to it unasked.
        what = (
            "what was read of an app (its property lists, its entitlements, the strings of "
            "its executable)"
            if platform == IOS
            else "decompiled code"
        )
        return SKIPPED, (
            f"The AI layer uses a hosted model, and {what} is not sent to it "
            "automatically. Request the review here, on this build, or set "
            "RS_APK_REVIEW_HOSTED=true to have every upload reviewed."
        )
    return QUEUED, ""


def plan(platform: str = "android", db: Session | None = None) -> dict[str, dict[str, Any]]:
    """The stages of a new job as they stand on this installation, for an
    Android app or an iOS one."""
    settings = get_settings()
    stages: dict[str, dict[str, Any]] = {}
    stages[MOBSF] = (
        {"status": QUEUED, "detail": ""}
        if mobsf.configured()
        else {"status": UNAVAILABLE, "detail": "MobSF is not configured (RS_MOBSF_URL)"}
    )
    if platform == IOS:
        # Nothing here decompiles an iOS app. What is reviewed is what the
        # analysis itself read of it (app/ipa/excerpts.py).
        stages[DECOMPILE] = {
            "status": UNAVAILABLE,
            "detail": (
                "An iOS app is not decompiled. Its property lists, its entitlements and the "
                "strings of its executable are what is reviewed"
            ),
        }
        state, why = review_policy(platform, db)
        stages[AI_REVIEW] = {"status": state, "detail": why}
        return stages
    tools = decompile.tools()
    if not settings.apk_decompile:
        stages[DECOMPILE] = {
            "status": UNAVAILABLE,
            "detail": "Decompiling is switched off (RS_APK_DECOMPILE)",
        }
    elif not tools["jadx"].available:
        stages[DECOMPILE] = {
            "status": UNAVAILABLE,
            "detail": "jadx is not installed where APKs are analysed",
        }
    else:
        stages[DECOMPILE] = {"status": QUEUED, "detail": ""}
    if stages[DECOMPILE]["status"] != QUEUED:
        stages[AI_REVIEW] = {
            "status": UNAVAILABLE,
            "detail": "There is no decompiled code to review without the decompile stage",
        }
    else:
        state, why = review_policy(db=db)
        stages[AI_REVIEW] = {"status": state, "detail": why}
    return stages


def wanted(platform: str = "android", db: Session | None = None) -> bool:
    """Would a job have anything to do? If not, the file need not be kept."""
    return any(s["status"] == QUEUED for s in plan(platform, db).values())


def availability(db: Session | None = None) -> dict[str, Any]:
    """For the settings page: which stages can run, and why not."""
    stages = plan(db=db)
    tools = decompile.tools()
    info: dict[str, Any] = {
        "stages": stages,
        "mobsf": {"configured": mobsf.configured(), "reachable": None, "detail": ""},
        "jadx": tools["jadx"].available,
        "apktool": tools["apktool"].available,
    }
    if mobsf.configured():
        settings = get_settings()
        try:
            with mobsf.MobsfClient(settings.mobsf_url, settings.mobsf_api_key) as client:
                client.ping()
            info["mobsf"]["reachable"] = True
        except mobsf.MobsfError as e:
            info["mobsf"].update(reachable=False, detail=str(e))
    return info


# ── Keeping the file for the job ─────────────────────────────────────────────


def keep(path: str) -> str:
    """Put a copy of an uploaded APK aside for a job that does not exist yet.
    Returns where; :func:`enqueue` gives it to the job, :func:`discard` drops it."""
    dest = os.path.join(jobs_dir(), f"pending-{secrets.token_hex(12)}.apk")
    try:
        os.link(path, dest)  # same filesystem: no second copy of the bytes
    except OSError:
        shutil.copyfile(path, dest)
    os.chmod(dest, 0o600)
    return dest


def discard(path: str | None) -> None:
    if path:
        with contextlib.suppress(OSError):
            os.unlink(path)


def enqueue(db: Session, analysis: ApkAnalysis, kept: str | None) -> bool:
    """Record the stages of ``analysis`` and, when there is anything to run and
    the file was kept, queue its job. Flushes; the caller commits. Returns
    whether a job was queued."""
    stages = plan(analysis.platform, db)
    runnable = kept is not None and any(s["status"] == QUEUED for s in stages.values())
    if not runnable:
        for stage in stages.values():
            if stage["status"] == QUEUED:  # the file is not there to run it on
                stage.update(status=SKIPPED, detail="The APK was not kept for this stage")
        discard(kept)
    else:
        assert kept is not None  # noqa: S101 — checked by `runnable`
        os.replace(kept, job_path(analysis.id))
    analysis.stages = stages
    analysis.job_status = QUEUED if runnable else "none"
    db.flush()
    return runnable


# ── Running a job ────────────────────────────────────────────────────────────


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _set(db: Session, analysis: ApkAnalysis, stage: str, **fields: Any) -> None:
    """Write one stage's state, and commit: the page reads it while the job runs."""
    entry = {**(analysis.stages or {}).get(stage, {}), **fields}
    analysis.stages = {**(analysis.stages or {}), stage: entry}
    db.commit()


def _begin(db: Session, analysis: ApkAnalysis, stage: str) -> bool:
    if (analysis.stages or {}).get(stage, {}).get("status") != QUEUED:
        return False
    _set(db, analysis, stage, status=RUNNING, started_at=_now(), detail="")
    return True


def _builtin_findings(db: Session, analysis: ApkAnalysis) -> dict[str, list[Finding]]:
    """The findings the built-in checks filed for this build, by rule id."""
    ids: list[uuid.UUID] = []
    for raw in analysis.finding_ids or []:
        with contextlib.suppress(ValueError):
            ids.append(uuid.UUID(str(raw)))
    by_rule: dict[str, list[Finding]] = {}
    if ids:
        ios = analysis.platform == IOS
        rows = db.scalars(
            select(Finding).where(
                Finding.id.in_(ids),
                Finding.test_class.in_(ipa_engine.CHECKS if ios else apk_rules.CHECKS),
            )
        )
        for f in rows:
            param = f.param or ""
            # An iOS rule's findings are told apart after a colon
            # ("ats_exception:api.example.com").
            rule = param.split(":", 1)[0] if ios else apk_rules.rule_id(param)
            by_rule.setdefault(rule, []).append(f)
    return by_rule


# The rules whose findings are each about one named thing — a component, a
# domain: MobSF agrees with such a finding only where it names the same one.
_NAMED = ("exported", "ats_exception", "ats_min_tls")


def _note_corroboration(builtin: dict[str, list[Finding]], said: dict[str, list[str]]) -> None:
    """Say on a built-in finding that MobSF reports the same thing: one
    finding with two sources, rather than two findings."""
    for rule, lines in said.items():
        for f in builtin.get(rule, []):
            if _MOBSF_AGREES in (f.evidence or ""):
                continue
            # For a component, only where MobSF names that component.
            name = (f.param or "").rpartition(":")[2] if rule in _NAMED else ""
            if name and not any(name in line for line in lines):
                continue
            f.evidence = f"{(f.evidence or '')[:3800]}\n{_MOBSF_AGREES}".strip()


_MOBSF_AGREES = "Also reported by MobSF."


def _run_mobsf(db: Session, analysis: ApkAnalysis, path: str) -> list:
    """Returns the findings the stage reopened."""
    builtin = _builtin_findings(db, analysis)
    try:
        if analysis.platform == IOS:
            result = mobsf.run(
                path, analysis.filename, analysis.package, reported=set(builtin), platform=IOS
            )
        else:
            result = mobsf.run(path, analysis.filename, analysis.package, reported=set(builtin))
    except mobsf.MobsfError as e:
        # What MobSF reported for an earlier build was not looked for this
        # time: say so, so it is not read as fixed.
        apk_service.extend(db, analysis, mobsf.TEST_CLASS, [], complete=False, detail=str(e)[:500])
        _set(db, analysis, MOBSF, status=FAILED, detail=str(e)[:500], finished_at=_now())
        return []
    unread = ", ".join(result.unread)
    new, reopened = apk_service.extend(
        db,
        analysis,
        mobsf.TEST_CLASS,
        result.findings,
        complete=not result.unread,
        detail=f"MobSF's report had parts that could not be read: {unread}" if unread else "",
        notes=[
            f"MobSF {result.summary.get('version') or ''}".strip()
            + (
                f", security score {result.summary['security_score']}/100"
                if result.summary.get("security_score") is not None
                else ""
            ),
            *(
                [
                    "What MobSF reports that a built-in check reports too is not filed twice: "
                    + ", ".join(sorted(result.corroborated))
                ]
                if result.corroborated
                else []
            ),
        ],
    )
    _note_corroboration(builtin, result.corroborated)
    found, targets = apk_service.endpoint_set(db, analysis, result.urls)
    analysis.endpoints = found.as_dict(targets)
    _set(
        db,
        analysis,
        MOBSF,
        status=DONE,
        finished_at=_now(),
        detail=f"{len(result.findings)} findings, {len(new)} new",
        info={**result.summary, "new": len(new), "reopened": len(reopened)},
    )
    return reopened


class _Stopped(Exception):
    """The executor is shutting down. The job is left as it stands — claimed,
    its stage running, its file kept — so that :func:`recover` starts it again
    when the executor is back."""


def _run_decompile(db: Session, analysis: ApkAnalysis, path: str) -> None:
    report = analysis.report or {}
    components = [c for c in report.get("components") or [] if isinstance(c, dict)]
    try:
        with decompile.decompile(path) as dec:
            if dec.sources is None:
                raise decompile.DecompileError("; ".join(dec.notes) or "jadx wrote no source")
            review = decompile.review(
                dec,
                package=analysis.package,
                components=[str(c.get("name", "")) for c in components],
                exported=[str(c.get("name", "")) for c in components if c.get("exported")],
            )
            notes = list(dec.notes)
    except decompile.DecompileError as e:
        if decompile.stopping():
            raise _Stopped from e
        _set(db, analysis, DECOMPILE, status=FAILED, detail=str(e)[:500], finished_at=_now())
        return
    analysis.code_excerpts = review.excerpts
    found, targets = apk_service.endpoint_set(db, analysis)
    found.merge_dict(review.endpoints.as_dict())
    analysis.endpoints = found.as_dict(targets)
    stats = review.stats
    _set(
        db,
        analysis,
        DECOMPILE,
        status=DONE,
        finished_at=_now(),
        detail=(
            f"{stats['files']:,} files decompiled, {stats['own_files']:,} of the app's own; "
            f"{stats['excerpts']} chosen for review"
        ),
        info={**stats, "notes": notes[:5], "endpoints": review.endpoints.as_dict()["path_count"]},
    )


def _run_review(db: Session, analysis: ApkAnalysis) -> None:
    from app.ai import service as ai_service
    from app.ai.agents import AgentError
    from app.ai.providers import AiDisabled, ProviderError

    excerpts = db.scalar(select(ApkAnalysis.code_excerpts).where(ApkAnalysis.id == analysis.id))
    if not excerpts:
        _set(
            db,
            analysis,
            AI_REVIEW,
            status=SKIPPED,
            finished_at=_now(),
            detail="No code was chosen for review",
        )
        return
    actor = db.get(User, analysis.uploaded_by)
    if actor is None:
        _set(db, analysis, AI_REVIEW, status=FAILED, finished_at=_now(), detail="No uploader")
        return
    try:
        proposal = ai_service.propose(db, AgentKind.APK_REVIEW, analysis.id, actor)
    except (AiDisabled, AiConfigError, ProviderError, AgentError) as e:
        db.rollback()
        _set(db, analysis, AI_REVIEW, status=FAILED, finished_at=_now(), detail=str(e)[:500])
        return
    proposed = len(proposal.proposed.get("findings") or [])
    _set(
        db,
        analysis,
        AI_REVIEW,
        status=DONE,
        finished_at=_now(),
        detail=(
            f"{proposed} finding{'' if proposed == 1 else 's'} proposed — waiting for a "
            "person to approve under Admin › AI agents"
            if proposed
            else "The review proposed no findings"
        ),
        info={
            "proposal_id": str(proposal.id),
            "proposed": proposed,
            "mode": proposal.mode,
            "model": proposal.model,
        },
    )


def run_job(sm: SessionFactory, analysis_id: uuid.UUID, owner: str) -> None:
    """Run the queued stages of one claimed job, in order, then delete the APK.
    Never raises: a stage that breaks is recorded on the stage."""
    path = job_path(analysis_id)
    reopened: list = []
    keep_file = False
    try:
        with sm() as db:
            analysis = db.scalar(
                select(ApkAnalysis)
                .where(ApkAnalysis.id == analysis_id)
                .options(undefer(ApkAnalysis.code_excerpts))
            )
            if analysis is None or analysis.job_status != RUNNING:
                return
            have_file = os.path.isfile(path)
            steps: tuple[tuple[str, Callable[[], Any]], ...] = (
                (MOBSF, lambda: reopened.extend(_run_mobsf(db, analysis, path))),
                (DECOMPILE, lambda: _run_decompile(db, analysis, path)),
                (AI_REVIEW, lambda: _run_review(db, analysis)),
            )
            for stage, step in steps:
                if (
                    stage == AI_REVIEW
                    and analysis.platform != IOS
                    and (analysis.stages or {}).get(DECOMPILE, {}).get("status") not in (DONE, None)
                ):
                    if (analysis.stages or {}).get(stage, {}).get("status") == QUEUED:
                        _set(
                            db,
                            analysis,
                            stage,
                            status=SKIPPED,
                            finished_at=_now(),
                            detail="The app was not decompiled, so there was no code to review",
                        )
                    continue
                if not _begin(db, analysis, stage):
                    continue
                if not have_file and stage != AI_REVIEW:
                    _set(
                        db,
                        analysis,
                        stage,
                        status=FAILED,
                        finished_at=_now(),
                        detail="The APK kept for this job was no longer there",
                    )
                    continue
                started = time.monotonic()
                try:
                    step()
                except _Stopped:
                    db.rollback()
                    keep_file = True
                    return
                except Exception as e:  # noqa: BLE001 — one stage must not sink the rest
                    log.exception("APK stage %s failed for analysis %s", stage, analysis_id)
                    db.rollback()
                    _set(
                        db,
                        analysis,
                        stage,
                        status=FAILED,
                        finished_at=_now(),
                        detail=f"The stage stopped on an internal error ({type(e).__name__})",
                    )
                else:
                    _set(db, analysis, stage, seconds=round(time.monotonic() - started, 1))
            analysis.job_status = DONE
            analysis.job_owner = ""
            stages = analysis.stages or {}
            audit.record(
                db,
                actor=db.get(User, analysis.uploaded_by),
                action="apk.deep_analysis",
                entity_type="apk_analysis",
                entity_id=analysis.id,
                project_id=analysis.project_id,
                target_id=analysis.target_id,
                details={
                    "runner": owner,
                    "stages": {name: stages.get(name, {}).get("status") for name in STAGES},
                    "findings_total": analysis.findings_total,
                    "findings_new": analysis.findings_new,
                    "endpoints": (analysis.endpoints or {}).get("path_count", 0),
                },
            )
            if reopened:
                from app import notify

                notify.findings_reopened(db, reopened, source="apk")
            db.commit()
    except Exception:
        log.exception("APK deep analysis %s crashed outside its stages", analysis_id)
        _give_up(sm, analysis_id, "The job stopped on an internal error")
    finally:
        # The file is not kept, whatever came of the job — unless the job was
        # cut short by a shutdown and is to be started again.
        if not keep_file:
            discard(path)


def _give_up(sm: SessionFactory, analysis_id: uuid.UUID, why: str) -> None:
    try:
        with sm() as db:
            analysis = db.get(ApkAnalysis, analysis_id)
            if analysis is None:
                return
            stages = dict(analysis.stages or {})
            for name, stage in stages.items():
                if stage.get("status") in (QUEUED, RUNNING):
                    stages[name] = {**stage, "status": FAILED, "detail": why, "finished_at": _now()}
            analysis.stages = stages
            analysis.job_status = DONE
            analysis.job_owner = ""
            db.commit()
    except Exception:
        log.exception("could not close out APK job %s", analysis_id)


def _thread(sm: SessionFactory, analysis_id: uuid.UUID, owner: str) -> None:
    try:
        run_job(sm, analysis_id, owner)
    finally:
        with _LOCK:
            _ACTIVE.discard(analysis_id)
            _THREADS.discard(threading.current_thread())
        try:
            dispatch(sm, owner)  # the next one in line
        except Exception:
            log.exception("could not start the next APK job")


def dispatch(sm: SessionFactory, owner: str) -> list[uuid.UUID]:
    """Claim queued jobs up to this executor's limit and start them. Called
    when a job is queued, when one ends, and on every executor poll."""
    started: list[uuid.UUID] = []
    if decompile.stopping():
        return started  # shutting down: what is queued waits for the next start
    with _LOCK:
        free = MAX_PARALLEL - len(_ACTIVE)
        if free <= 0:
            return started
        with sm() as db:
            rows = list(
                db.scalars(
                    select(ApkAnalysis)
                    .where(ApkAnalysis.job_status == QUEUED)
                    .order_by(ApkAnalysis.created_at.asc())
                    .limit(free)
                    .with_for_update(skip_locked=True, of=ApkAnalysis)
                )
            )
            for analysis in rows:
                analysis.job_status = RUNNING
                analysis.job_owner = owner
                analysis.job_attempts += 1
                started.append(analysis.id)
            db.commit()
        for analysis_id in started:
            _ACTIVE.add(analysis_id)
            thread = threading.Thread(
                target=_thread,
                args=(sm, analysis_id, owner),
                daemon=True,
                name=f"apk-deep-{analysis_id}",
            )
            _THREADS.add(thread)
            thread.start()
    return started


def recover(db: Session, owner: str) -> int:
    """At an executor's start: the jobs it had claimed when it last stopped.
    One whose file is still there is queued again (once); the rest are closed
    out. Returns how many were queued again. The caller commits."""
    requeued = 0
    rows = db.scalars(
        select(ApkAnalysis).where(ApkAnalysis.job_status == RUNNING, ApkAnalysis.job_owner == owner)
    )
    for analysis in rows:
        stages = dict(analysis.stages or {})
        again = analysis.job_attempts < MAX_ATTEMPTS and os.path.isfile(job_path(analysis.id))
        for name, stage in stages.items():
            if stage.get("status") != RUNNING:
                continue
            stages[name] = (
                {**stage, "status": QUEUED, "detail": "Started again after a restart"}
                if again
                else {
                    **stage,
                    "status": FAILED,
                    "detail": "Interrupted by a restart",
                    "finished_at": _now(),
                }
            )
        if not again:
            for name, stage in stages.items():
                if stage.get("status") == QUEUED:
                    stages[name] = {**stage, "status": FAILED, "detail": "Interrupted by a restart"}
            discard(job_path(analysis.id))
        analysis.stages = stages
        analysis.job_status = QUEUED if again else DONE
        analysis.job_owner = ""
        requeued += int(again)
    return requeued


def sweep_files(db: Session, max_age_seconds: float = 6 * 3600) -> int:
    """Remove APKs in the jobs directory that no waiting job owns: a copy put
    aside for an upload that never became an analysis, or one a crash left."""
    removed = 0
    waiting = {
        str(i)
        for i in db.scalars(
            select(ApkAnalysis.id).where(ApkAnalysis.job_status.in_((QUEUED, RUNNING)))
        )
    }
    now = time.time()
    for name in os.listdir(jobs_dir()):
        path = os.path.join(jobs_dir(), name)
        stem = name.rsplit(".", 1)[0]
        with contextlib.suppress(OSError):
            if stem not in waiting and now - os.path.getmtime(path) > max_age_seconds:
                os.unlink(path)
                removed += 1
    return removed


def shutdown(timeout: float = 5.0) -> bool:
    """For an executor that is stopping: start no more jobs, end the
    decompilers this process has running — each is a JVM in a session of its
    own, which nothing else ends — and wait up to ``timeout`` for the job
    threads to leave. A job cut short this way keeps its claim and its file,
    and is started again by :func:`recover`. Returns whether they all left."""
    decompile.stop()
    return wait_idle(timeout)


def wait_idle(timeout: float = 10.0) -> bool:
    """Block until this process runs no job, or ``timeout`` passes. For tests
    and an orderly shutdown."""
    deadline = time.monotonic() + timeout
    while True:
        with _LOCK:
            threads = [t for t in _THREADS if t is not threading.current_thread()]
        if not threads:
            return True
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        threads[0].join(left)
