"""Run one command in a network of its own, whose only way out is one proxy.

    python -I engine_cell.py 127.0.0.1:PORT -- command [argument ...]

An engine (Nuclei, ZAP) is told to send its traffic through the scope proxy.
Told, not made to: a template or an add-on that opens a connection of its own
goes where it likes. Started through this file, it cannot. The command runs
in a new network namespace that holds a loopback interface and nothing else:
no route to the target, to the installation's database or to the internet,
over IPv4 or IPv6. Inside it, 127.0.0.1:PORT answers as the scope proxy
does, because this process relays each connection made there to the real
proxy, through a door that was left outside before the namespace was made.

How it is put together:

- The process forks. The child (the door) stays in the network it was
  started in. All it does is open a connection to the one address it was
  given when asked, and hand that connection over a socket pair.
- The parent makes a user namespace and a network namespace, brings the
  loopback interface up, listens on 127.0.0.1:PORT, gives up every
  capability a program it starts could inherit, and starts the command.
- The command's output and exit status are its own: its standard streams
  are the ones this process was given, and this process exits as it did
  (128 + the signal's number where a signal ended it). A stop sent to the
  process group reaches the command itself; were this process killed alone,
  the command and the door are killed with it.

No privilege is needed where the kernel lets an ordinary user make user
namespaces (the same condition as Chromium's sandbox; under Docker,
deploy/seccomp-chromium.json). Where it does not, this exits with status 97
before the command is started, and app/scanning/engine_hold.py decides what
then happens.

This file is run by path with ``python -I`` and uses the standard library
only: it must not import the application, whose settings hold the database
address and the secret key.
"""

from __future__ import annotations

import contextlib
import ctypes
import fcntl
import os
import signal
import socket
import struct
import subprocess
import sys
import threading

# The command was not started: the cell could not be made.
EXIT_NO_CELL = 97
# The arguments were not understood.
EXIT_USAGE = 96

CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
_SIOCGIFFLAGS, _SIOCSIFFLAGS, _IFF_UP = 0x8913, 0x8914, 0x1
_PR_SET_PDEATHSIG, _PR_SET_NO_NEW_PRIVS, _PR_CAPBSET_DROP = 1, 38, 24
_DOOR_TIMEOUT = 10.0
_CHUNK = 65536


def _door(control: socket.socket, address: tuple[str, int]) -> None:
    """The half that stays outside. For each byte received, connect to
    ``address`` and pass the connection back; ``x`` if that failed. Ends when
    the other half does."""
    _die_with_parent()
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        # The command's output must end when the command does, not when this does.
        os.dup2(null, fd)
    while True:
        try:
            asked = control.recv(1)
        except OSError:
            return
        if not asked:
            return
        try:
            out = socket.create_connection(address, timeout=_DOOR_TIMEOUT)
        except OSError:
            with contextlib.suppress(OSError):
                control.send(b"x")
            continue
        try:
            out.settimeout(None)
            socket.send_fds(control, [b"k"], [out.fileno()])
        except OSError:
            return
        finally:
            out.close()


def _die_with_parent() -> None:
    """Killed when the process that started this one ends, however it ends:
    a stop that reached only that process leaves nothing running."""
    with contextlib.suppress(Exception):
        ctypes.CDLL(None).prctl(_PR_SET_PDEATHSIG, int(signal.SIGKILL), 0, 0, 0)


def _write(path: str, text: str) -> None:
    with open(path, "w", encoding="ascii") as fh:
        fh.write(text)


def _enter_cell() -> None:
    """A user namespace in which this user is itself, and a network namespace
    with its loopback interface up. Raises OSError where the host refuses."""
    uid, gid = os.getuid(), os.getgid()
    os.unshare(CLONE_NEWUSER | CLONE_NEWNET)
    # A process that may not change its groups: the condition on which an
    # ordinary user may write the group map.
    with contextlib.suppress(OSError):
        _write("/proc/self/setgroups", "deny")
    _write("/proc/self/gid_map", f"{gid} {gid} 1")
    _write("/proc/self/uid_map", f"{uid} {uid} 1")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        name = struct.pack("16sH14x", b"lo", 0)
        flags = struct.unpack("16sH14x", fcntl.ioctl(s, _SIOCGIFFLAGS, name))[1]
        fcntl.ioctl(s, _SIOCSIFFLAGS, struct.pack("16sH14x", b"lo", flags | _IFF_UP))


def _give_up_capabilities() -> None:
    """Nothing this process starts holds a capability in the cell, whoever it
    runs as, and nothing it starts can gain one (a set-user-ID file, a file
    capability)."""
    libc = ctypes.CDLL(None, use_errno=True)
    for cap in range(64):
        libc.prctl(_PR_CAPBSET_DROP, cap, 0, 0, 0)  # past the last one: EINVAL, ignored
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "no_new_privs was refused")


def _copy(source: socket.socket, sink: socket.socket) -> None:
    try:
        while True:
            data = source.recv(_CHUNK)
            if not data:
                break
            sink.sendall(data)
    except OSError:
        pass
    finally:
        # The other direction may still have something to say.
        with contextlib.suppress(OSError):
            sink.shutdown(socket.SHUT_WR)


def _relay(inner: socket.socket, control: socket.socket, asking: threading.Lock) -> None:
    """One connection made inside the cell, carried to the proxy and back."""
    outer: socket.socket | None = None
    try:
        with asking:
            control.send(b"c")
            answer, fds, _flags, _addr = socket.recv_fds(control, 1, 1)
        if answer != b"k" or not fds:
            return
        outer = socket.socket(fileno=fds[0])
        back = threading.Thread(target=_copy, args=(outer, inner), daemon=True)
        back.start()
        _copy(inner, outer)
        back.join()
    except OSError:
        pass
    finally:
        for s in (inner, outer):
            if s is not None:
                with contextlib.suppress(OSError):
                    s.close()


def _serve(listener: socket.socket, control: socket.socket) -> None:
    asking = threading.Lock()
    while True:
        try:
            inner, _peer = listener.accept()
        except OSError:
            return
        threading.Thread(target=_relay, args=(inner, control, asking), daemon=True).start()


def _not_mine(_signum: int, _frame: object) -> None:
    """A stop is the command's to act on; this process leaves after it."""


def main(argv: list[str]) -> int:
    if len(argv) < 4 or argv[2] != "--":
        sys.stderr.write("usage: engine_cell.py HOST:PORT -- command [argument ...]\n")
        return EXIT_USAGE
    host, _, port_text = argv[1].rpartition(":")
    if not host or not port_text.isdigit() or not 0 < int(port_text) < 65536:
        sys.stderr.write("engine_cell: the proxy is named as HOST:PORT\n")
        return EXIT_USAGE
    port = int(port_text)
    command = argv[3:]

    inside, outside = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    door = os.fork()
    if door == 0:
        inside.close()
        try:
            _door(outside, (host, port))
        finally:
            os._exit(0)
    outside.close()

    try:
        _enter_cell()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(256)
        _give_up_capabilities()
    except (OSError, AttributeError) as e:  # AttributeError: no os.unshare (not Linux)
        sys.stderr.write(f"engine_cell: no cell on this host: {e}\n")
        return EXIT_NO_CELL

    # A stop is sent to the whole process group: the command hears it itself,
    # and this process leaves when the command has.
    # A handler, not SIG_IGN: an ignored signal stays ignored in the command
    # this starts, and a stop would not reach it.
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, _not_mine)
    try:
        # No thread is running yet: the call made between fork and exec is safe.
        proc = subprocess.Popen(command, preexec_fn=_die_with_parent)  # noqa: S603, PLW1509
    except OSError as e:
        sys.stderr.write(f"engine_cell: {command[0]} failed to start: {e}\n")
        return 127
    threading.Thread(target=_serve, args=(listener, inside), daemon=True).start()
    status = proc.wait()
    return 128 - status if status < 0 else status


if __name__ == "__main__":
    code = main(sys.argv)
    with contextlib.suppress(Exception):
        sys.stdout.flush()
        sys.stderr.flush()
    # Relay threads may still hold connections: nothing is waited for.
    os._exit(code)
