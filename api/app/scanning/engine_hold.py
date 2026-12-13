"""Whether an engine is held to the scope proxy by the kernel, and the
command that holds it.

The scope proxy refuses what is out of scope, but an engine is only told to
use it (``nuclei -proxy``, ZAP's ``httpProxy``). ``RS_ENGINE_HOLD`` decides
what stands behind the telling:

- ``auto`` (the default): an engine is started in a network of its own
  (app/scanning/engine_cell.py) where this host allows that, and as before
  where it does not. The system check says which.
- ``required``: an engine is never started outside one. Where the host does
  not allow it, the engine does not run and the scan says so.
- ``off``: as before.

Whether the host allows it is tried once in a process, with a client of this
module's own and two listeners on this machine's loopback interface: nothing
is sent anywhere else.
"""

from __future__ import annotations

import os
import secrets
import socket
import subprocess
import sys
import threading
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.config import get_settings

CELL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "engine_cell.py")
EXIT_NO_CELL = 97
SELF_TEST_TIMEOUT = 20.0
# An address reserved for documentation (RFC 5737). The probe asks the kernel
# for a route to it and sends nothing.
_NOWHERE = "192.0.2.1"

HOW_TO_ALLOW = (
    "The host must let an ordinary user make user namespaces: under Docker, "
    "start the container with deploy/seccomp-chromium.json (RS_SECCOMP_PROFILE), "
    "as for the browser's sandbox."
)


class Unavailable(Exception):
    """``RS_ENGINE_HOLD=required`` and this host does not allow the hold."""


@dataclass(frozen=True)
class Tried:
    works: bool
    why: str = ""  # what was seen when it did not


_tried: Tried | None = None
_lock = threading.Lock()

# Run inside the cell. Prints "held" when the only interface is the loopback
# one, there is no route to an address elsewhere, a port open on the real
# loopback interface is not there, and the proxy's port answers.
_PROBE = """
import socket, sys
port, other, token, nowhere = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
names = sorted(name for _, name in socket.if_nameindex())
if names != ["lo"]:
    sys.exit("interfaces in the cell: " + ", ".join(names))
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    try:
        s.connect((nowhere, 9))
    except OSError:
        pass
    else:
        sys.exit("the cell has a route out")
try:
    socket.create_connection(("127.0.0.1", other), timeout=3).close()
except OSError:
    pass
else:
    sys.exit("a port of the host's own loopback interface answers in the cell")
with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
    s.sendall(token.encode())
    s.shutdown(socket.SHUT_WR)
    if s.recv(200).decode() != token[::-1]:
        sys.exit("the proxy's port did not answer through the cell")
print("held")
"""


def mode() -> str:
    """ "auto", "required" or "off": RS_ENGINE_HOLD."""
    return get_settings().engine_hold


def cell_command(argv: list[str], proxy: tuple[str, int]) -> list[str]:
    """``argv`` as it is started in a cell whose way out is ``proxy``."""
    return [sys.executable, "-I", CELL, f"{proxy[0]}:{proxy[1]}", "--", *argv]


def _answer(listener: socket.socket) -> None:
    """The self-test's stand-in for the proxy: what it is sent, backwards."""
    try:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(5)
            conn.sendall(conn.recv(200)[::-1])
    except OSError:
        pass


def _try() -> Tried:
    token = secrets.token_hex(8)
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as proxy,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as other,
    ):
        for listener in (proxy, other):
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            listener.settimeout(SELF_TEST_TIMEOUT)
        threading.Thread(target=_answer, args=(proxy,), daemon=True).start()
        probe = [
            sys.executable,
            "-I",
            "-c",
            _PROBE,
            str(proxy.getsockname()[1]),
            str(other.getsockname()[1]),
            token,
            _NOWHERE,
        ]
        try:
            done = subprocess.run(  # noqa: S603  (this module's own argv, no shell)
                cell_command(probe, ("127.0.0.1", proxy.getsockname()[1])),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=SELF_TEST_TIMEOUT,
                stdin=subprocess.DEVNULL,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"},
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            return Tried(False, f"the trial did not finish: {e}")
    if done.returncode == 0 and done.stdout.strip() == "held":
        return Tried(True)
    said = (done.stderr.strip() or done.stdout.strip()).splitlines()
    if said:
        return Tried(False, said[-1][:300])
    return Tried(False, f"the trial ended with status {done.returncode}")


def tried() -> Tried:
    """Whether this host allows the hold: tried once in a process."""
    global _tried
    with _lock:
        if _tried is None:
            _tried = _try()
        return _tried


def reset() -> None:
    """Forget what was tried (tests)."""
    global _tried
    with _lock:
        _tried = None


def holds() -> bool:
    """Whether an engine started now is started in a cell."""
    return mode() != "off" and tried().works


def command(argv: list[str], proxy_url: str) -> list[str]:
    """The command an engine is started with: in a cell where the hold is on
    and the host allows it, ``argv`` itself otherwise. Raises
    :class:`Unavailable` where the hold is required and cannot be had."""
    chosen = mode()
    if chosen == "off":
        return argv
    result = tried()
    if not result.works:
        if chosen == "required":
            raise Unavailable(
                "the engine hold is required (RS_ENGINE_HOLD=required) and this host "
                f"does not allow it: {result.why}"
            )
        return argv
    proxy = urlsplit(proxy_url)
    return cell_command(argv, (proxy.hostname or "127.0.0.1", proxy.port or 80))


def facts() -> dict[str, object]:
    """For the system check: the mode, and what the trial showed (None where
    the hold is off and nothing was tried)."""
    chosen = mode()
    if chosen == "off":
        return {"mode": chosen, "works": None, "why": ""}
    result = tried()
    return {"mode": chosen, "works": result.works, "why": result.why}
