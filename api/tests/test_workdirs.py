"""Working directories a killed engine run left behind (app/workdirs.py)."""

import os
import subprocess
import sys

from app import workdirs


def _dead_pid() -> int:
    proc = subprocess.Popen([sys.executable, "-c", "pass"])  # noqa: S603
    proc.wait()
    return proc.pid


def test_directories_of_dead_processes_are_removed_and_live_ones_kept(tmp_path) -> None:
    dead = _dead_pid()
    stale_zap = tmp_path / f"rs-zap-{dead}-abc"
    stale_zap.mkdir()
    (stale_zap / "plan.yaml").write_text("Cookie: sid=SECRET")
    stale_nuclei = tmp_path / f"rs-nuclei-{dead}-def"
    stale_nuclei.mkdir()
    # At startup this process has no run of its own yet: its pid was reused.
    own = tmp_path / f"{workdirs.prefix('decompile')}xyz"
    own.mkdir()
    live = tmp_path / f"rs-zap-{os.getppid()}-live"
    live.mkdir()
    other = tmp_path / "rs-zap-notapid"
    other.mkdir()
    unrelated = tmp_path / "something-else"
    unrelated.mkdir()
    a_file = tmp_path / f"rs-zap-{dead}-file"
    a_file.write_text("x")
    link = tmp_path / f"rs-zap-{dead}-link"
    link.symlink_to(unrelated)

    assert workdirs.sweep_stale(str(tmp_path)) == 3
    left = sorted(p.name for p in tmp_path.iterdir())
    assert left == sorted([live.name, other.name, unrelated.name, a_file.name, link.name])
    assert workdirs.sweep_stale(str(tmp_path)) == 0
    assert workdirs.sweep_stale(str(tmp_path / "missing")) == 0


def test_engine_directories_carry_the_makers_pid() -> None:
    assert workdirs.prefix("zap") == f"rs-zap-{os.getpid()}-"
    assert workdirs._NAME_RE.match(workdirs.prefix("nuclei") + "x")
