"""Uploaded files handed to a scanner the operator chose, before they are used.

RiftScope ships no scanner and contacts none. Where ``RS_UPLOAD_SCAN_COMMAND``
names a program, every uploaded file is written to a private temporary file
(or is one already) and that program is run on it:

- **without a shell.** The setting is split into arguments once, the way a
  shell would split it, and the program is started with those arguments;
  ``|``, ``;``, ``$VAR`` and backticks are characters like any other. The
  file is named by ``{file}`` where an argument holds it, or by one more
  argument at the end. The name is a path this process made: nothing the
  sender typed reaches the command line.
- **with nothing of ours in its environment.** It is given ``PATH``, a
  language and a temporary directory, and none of the installation's keys.
- **inside a time limit** (``RS_UPLOAD_SCAN_TIMEOUT_SECONDS``); past it the
  program and what it started are killed.

What it answers is its exit status, as ``clamscan`` and ``clamdscan`` use
it: 0, nothing found, and the upload goes on; 1, something found, and the
upload is refused; anything else, the scanner failed. A scanner that failed,
could not be started, ran out of time or is misconfigured **refuses the
upload**: with a scanner configured, no file is taken that it did not pass.

With the setting empty nothing here runs and uploads are taken as before.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import shlex
import shutil
import signal
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import timedelta

from fastapi import HTTPException, status
from sqlalchemy.exc import SQLAlchemyError

from app import audit
from app.config import Settings, get_settings
from app.db import get_sessionmaker
from app.models import User

log = logging.getLogger("riftscope.uploads")

PLACEHOLDER = "{file}"
CLEAN, FOUND = 0, 1
# How much of what the scanner printed is kept for the process log.
_OUTPUT_KEPT = 2000
# A scanner that fails is written to the audit log once in this time for the
# same person; the process log has every failure.
FAILED_EVERY = timedelta(hours=1)

REFUSED_FOUND = (
    "This file was refused: the scanner of this installation reported it. Nothing was stored."
)
REFUSED_FAILED = (
    "This file could not be checked: the scanner of this installation did not finish. "
    "Nothing was stored. Try again, and tell your administrator if it keeps happening "
    "(Admin → System check → Upload scanning)."
)


class Misconfigured(ValueError):
    """``RS_UPLOAD_SCAN_COMMAND`` cannot be run as written."""


@dataclass(frozen=True)
class Verdict:
    """What one run of the scanner came to."""

    passed: bool
    found: bool
    # For the process log and the audit entry; never shown to the sender.
    why: str


def arguments(settings: Settings | None = None) -> list[str]:
    """The configured command as arguments ([] where none is configured)."""
    written = (settings or get_settings()).upload_scan_command.strip()
    if not written:
        return []
    try:
        parts = shlex.split(written)
    except ValueError as e:
        raise Misconfigured(f"RS_UPLOAD_SCAN_COMMAND cannot be read as a command: {e}") from e
    return parts


def configured(settings: Settings | None = None) -> bool:
    return bool((settings or get_settings()).upload_scan_command.strip())


def problem(settings: Settings | None = None) -> str | None:
    """Why the configured scanner cannot run (None: it can, or none is
    configured). Uploads are refused while this says something."""
    try:
        parts = arguments(settings)
    except Misconfigured as e:
        return str(e)
    if not parts:
        return None
    if shutil.which(parts[0], path=_environment()["PATH"]) is None:
        return (
            f"RS_UPLOAD_SCAN_COMMAND names a program that is not in the API's container "
            f"or cannot be run by it: {parts[0]}"
        )
    return None


def _environment() -> dict[str, str]:
    """What the scanner is started with: none of this process's settings."""
    return {
        "PATH": os.environ.get("PATH") or "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "TMPDIR": tempfile.gettempdir(),
    }


def _argv(parts: list[str], path: str) -> list[str]:
    if any(PLACEHOLDER in part for part in parts[1:]):
        return [parts[0], *(part.replace(PLACEHOLDER, path) for part in parts[1:])]
    return [*parts, path]


def run(path: str, settings: Settings | None = None) -> Verdict:
    """Run the configured scanner on the file at ``path`` and say what came
    of it. Blocking: call it off the event loop."""
    settings = settings or get_settings()
    try:
        parts = arguments(settings)
    except Misconfigured as e:
        return Verdict(False, False, str(e))
    if not parts:
        return Verdict(True, False, "no scanner is configured")
    limit = settings.upload_scan_timeout_seconds
    with tempfile.TemporaryFile() as said:
        try:
            child = subprocess.Popen(  # noqa: S603 — the operator's command, as arguments, no shell
                _argv(parts, path),
                stdin=subprocess.DEVNULL,
                stdout=said,
                stderr=subprocess.STDOUT,
                env=_environment(),
                cwd=tempfile.gettempdir(),
                close_fds=True,
                # Its own process group, so that what it starts ends with it.
                start_new_session=True,
            )
        except OSError as e:
            return Verdict(False, False, f"the scanner could not be started: {e.strerror or e}")
        try:
            code = child.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(child.pid, signal.SIGKILL)
            child.wait()
            return Verdict(False, False, f"the scanner did not finish in {limit} seconds")
        said.seek(0)
        output = _printable(said.read(_OUTPUT_KEPT))
    if code == CLEAN:
        return Verdict(True, False, "nothing found")
    if code == FOUND:
        return Verdict(False, True, output or "the scanner reported the file")
    ended = f"signal {-code}" if code < 0 else f"status {code}"
    return Verdict(
        False, False, f"the scanner ended with {ended}" + (f": {output}" if output else "")
    )


def _printable(raw: bytes) -> str:
    """The scanner's own words on one line: it read a file a stranger sent,
    and what it prints may quote it."""
    text = raw.decode("utf-8", errors="replace")
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:500]


def _record(action: str, actor: User | None, digest: str, details: dict[str, object]) -> None:
    """An audit entry in a transaction of its own: the request's ends with
    the refusal. A scanner that fails is written once an hour for the same
    person; a file it reported, every time."""
    try:
        with get_sessionmaker()() as own:
            if action == "upload.scan_failed" and actor is not None:
                audit.record_read(
                    own,
                    actor=actor,
                    action=action,
                    entity_type="upload_scanner",
                    entity_id="scanner",
                    details=details,
                    every=FAILED_EVERY,
                )
                return
            audit.record(
                own,
                action=action,
                entity_type="upload",
                entity_id=digest,
                actor=actor,
                details=details,
            )
            own.commit()
    except SQLAlchemyError:
        log.exception("an upload the scanner refused could not be written to the audit log")


def _digest(path: str) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as fh:
        while chunk := fh.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _checked(path: str, what: str, actor: User | None) -> None:
    verdict = run(path)
    if verdict.passed:
        return
    try:
        digest, size = _digest(path)
    except OSError:
        digest, size = "", 0
    details: dict[str, object] = {"what": what, "size": size, "sha256": digest}
    if verdict.found:
        log.warning(
            "upload refused, the scanner reported it: %s, %d bytes, sha256 %s (%s)",
            what,
            size,
            digest,
            verdict.why,
        )
        _record("upload.scan_refused", actor, digest, {**details, "scanner_said": verdict.why})
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, REFUSED_FOUND)
    log.error("upload refused, the scanner failed: %s, %d bytes (%s)", what, size, verdict.why)
    _record("upload.scan_failed", actor, digest, {**details, "why": verdict.why})
    raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, REFUSED_FAILED)


async def check_path(path: str, *, what: str, actor: User | None = None) -> None:
    """Pass the file at ``path`` to the scanner where one is configured;
    raises the refusal where it does not pass. ``what`` names the kind of
    upload in the logs (never the name its sender gave it)."""
    if not configured():
        return
    await asyncio.to_thread(_checked, path, what, actor)


async def check_bytes(data: bytes, *, what: str, actor: User | None = None) -> None:
    """As :func:`check_path`, for an upload held in memory: it is written to
    a private temporary file for the scanner and removed afterwards."""
    if not configured() or not data:
        return

    def through_a_file() -> None:
        fd, path = tempfile.mkstemp(prefix="rs-scan-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            _checked(path, what, actor)
        finally:
            with contextlib.suppress(OSError):
                os.unlink(path)

    await asyncio.to_thread(through_a_file)
