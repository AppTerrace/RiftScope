"""Private working directories of the programs RiftScope runs (Nuclei, ZAP,
the APK decompilers), and removing the ones a killed process left behind.

Each run gets a directory that is removed when the run ends. A process that
is killed mid-run (SIGKILL, a container stopped, the machine restarted) never
gets to remove it — and a ZAP directory holds the plan of an authenticated
scan, session headers included, in plain text. So the directory's name carries
the pid of the process that made it, and whichever process executes scans
removes, when it starts, the ones whose maker is gone.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile

log = logging.getLogger("riftscope.workdirs")

_NAME_RE = re.compile(r"^rs-(nuclei|zap|decompile|render)-(\d+)-")


def prefix(kind: str) -> str:
    """The ``prefix`` of a working directory of this process (``kind`` is
    nuclei, zap, decompile or render)."""
    return f"rs-{kind}-{os.getpid()}-"


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, and is someone else's
    return True


def sweep_stale(root: str | None = None) -> int:
    """Remove the working directories no live process owns. Called once when an
    executor starts, before it runs anything: at that moment a directory with
    this process's own pid is a leftover too (a restarted container hands out
    the same pids again). Returns how many were removed."""
    root = root or tempfile.gettempdir()
    removed = 0
    try:
        names = os.listdir(root)
    except OSError:
        return 0
    for name in names:
        m = _NAME_RE.match(name)
        if m is None:
            continue
        pid = int(m.group(2))
        if pid != os.getpid() and _alive(pid):
            continue
        path = os.path.join(root, name)
        if os.path.islink(path) or not os.path.isdir(path):
            continue
        shutil.rmtree(path, ignore_errors=True)
        removed += not os.path.exists(path)
    if removed:
        log.warning("removed %d working director(ies) left by an interrupted run", removed)
    return removed
