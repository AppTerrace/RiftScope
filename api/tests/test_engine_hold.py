"""The engine hold (app/scanning/engine_hold.py, engine_cell.py): Nuclei and
ZAP are told to use the scope proxy; started in a cell, they are made to.

Everything here runs on this machine's loopback interface: the "target" is a
server this file starts, the "engine" a small program of this file's own.
The real engines are run the same way by .github/smoke-nuclei and smoke-zap.
Where the host does not let an ordinary user make user namespaces, the tests
that need a cell are skipped and say why.
"""

from __future__ import annotations

import contextlib
import http.server
import os
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest

from app import system_check
from app.config import get_settings
from app.scanning import engine_hold, engines
from app.scanning.policy import EgressContext
from app.scanning.proxy_thread import ProxyThread

HTTP_TEMPLATE = """\
id: example

info:
  name: Example
  author: riftscope
  severity: low

http:
  - method: GET
    path:
      - "{{BaseURL}}/x"
    matchers:
      - type: status
        status:
          - 200
"""


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    """Each test tries the host for itself, with the hold on as shipped."""
    monkeypatch.setattr(get_settings(), "engine_hold", "auto")
    engine_hold.reset()
    yield
    engine_hold.reset()


@pytest.fixture
def cell():
    """The host allows the hold (or the test is skipped, with what was seen)."""
    tried = engine_hold.tried()
    if not tried.works:
        pytest.skip(f"this host does not allow the engine hold: {tried.why}")


class _Lab(http.server.BaseHTTPRequestHandler):
    """The target: answers every GET and remembers who asked for what."""

    seen: list[str] = []

    def log_message(self, *args):
        pass

    def do_GET(self) -> None:
        type(self).seen.append(self.path)
        body = b"the lab answered"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def lab():
    _Lab.seen = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Lab)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _ctx(port: int) -> EgressContext:
    now = datetime.now(UTC)
    return EgressContext(
        allowed_hosts=frozenset({"localhost"}),
        allowed_ports=frozenset({port}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_private_ips=True,
    )


# What an engine that does not keep to its proxy would do: ask through the
# proxy it was given, then open a connection of its own to the same server.
_CLIENT = """
import socket, sys, urllib.request
proxy, port, other = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy}))
answer = opener.open(f"http://localhost:{port}/asked", timeout=10).read().decode()
print("through the proxy:", answer)
try:
    opener.open(f"http://localhost:{other}/elsewhere", timeout=10)
    print("out of scope: answered")
except Exception as e:
    print("out of scope:", getattr(e, "code", type(e).__name__))
for name in ("127.0.0.1", "localhost", "::1"):
    try:
        socket.create_connection((name, port), timeout=3).close()
        print("by itself:", name, "reached")
    except OSError as e:
        print("by itself:", name, type(e).__name__)
"""


def _run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    """Started as an engine is: with an environment of its own, so that a
    NO_PROXY of this machine's does not send the stand-in around its proxy."""
    return subprocess.run(  # noqa: S603
        argv,
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"},
        check=False,
    )


def test_a_held_program_reaches_the_target_through_the_scope_proxy_and_no_other_way(
    cell, lab
) -> None:
    """The proxy's rules are all that is left: in scope it answers, out of
    scope it refuses, and a connection the program opens by itself (IPv4 or
    IPv6) finds nothing, though the server is on this very machine."""
    with (
        socket.socket() as other,
        ProxyThread(_ctx(lab)) as proxy,
    ):
        other.bind(("127.0.0.1", 0))
        other.listen(1)
        client = [sys.executable, "-I", "-c", _CLIENT, proxy.proxy_url, str(lab)]
        client.append(str(other.getsockname()[1]))
        done = _run(engine_hold.command(client, proxy.proxy_url))
        said = done.stdout.splitlines()
        assert done.returncode == 0, done.stderr
        assert said[0] == "through the proxy: the lab answered"
        assert said[1] == "out of scope: 403"
        # Refused, or (where the cell has no IPv6 address) not even tried.
        assert len(said) == 5 and not any("reached" in line for line in said[2:]), said
        assert said[2] == "by itself: 127.0.0.1 ConnectionRefusedError"
        assert proxy.allowed == 1 and proxy.denied == 1
    assert _Lab.seen == ["/asked"]

    # The same program outside a cell reaches the server by itself: this is
    # what "told, not made to" comes to, and what the lines above rule out.
    with ProxyThread(_ctx(lab)) as proxy:
        free = _run([sys.executable, "-I", "-c", _CLIENT, proxy.proxy_url, str(lab), "1"])
    assert "by itself: 127.0.0.1 reached" in free.stdout


def test_the_cell_has_a_loopback_interface_and_nothing_else(cell) -> None:
    probe = (
        "import socket, os\n"
        "print(sorted(n for _, n in socket.if_nameindex()))\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "try:\n    s.connect(('192.0.2.1', 9)); print('a route out')\n"
        "except OSError as e:\n    print(e.strerror)\n"
        "status = open('/proc/self/status').read()\n"
        "print([l.split()[1] for l in status.splitlines() "
        "if l.startswith(('CapEff', 'CapBnd', 'NoNewPrivs'))])\n"
        "print(os.getuid())\n"
    )
    done = _run(engine_hold.cell_command([sys.executable, "-I", "-c", probe], ("127.0.0.1", 9)))
    assert done.returncode == 0, done.stderr
    interfaces, route, held, uid = done.stdout.splitlines()
    assert interfaces == "['lo']"
    assert route == "Network is unreachable"
    # No capability in the cell, none to be had from a file, and the same user.
    assert held == "['0000000000000000', '0000000000000000', '1']"
    assert int(uid) == os.getuid()


def test_the_programs_output_and_exit_status_are_its_own(cell) -> None:
    done = _run(
        engine_hold.cell_command(["sh", "-c", "echo out; echo err >&2; exit 7"], ("127.0.0.1", 9))
    )
    assert (done.returncode, done.stdout, done.stderr) == (7, "out\n", "err\n")
    # Ended by a signal: 128 + its number, as a shell reports it. And the
    # signal was not ignored: a program started in a cell can be stopped.
    done = _run(engine_hold.cell_command(["sh", "-c", "kill -TERM $$"], ("127.0.0.1", 9)))
    assert done.returncode == 128 + signal.SIGTERM
    missing = _run(engine_hold.cell_command(["/nonexistent/engine"], ("127.0.0.1", 9)))
    assert missing.returncode == 127 and "failed to start" in missing.stderr


def _alive(group: int) -> list[str]:
    """The processes of a group that are still running (not merely waiting
    to be collected)."""
    out = subprocess.run(  # noqa: S603
        ["ps", "-o", "stat=,comm=", "-g", str(group)],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    return [line for line in out.splitlines() if line.strip() and not line.lstrip().startswith("Z")]


@pytest.mark.parametrize("how", ["the group is stopped", "the helper alone is killed"])
def test_stopping_a_held_program_leaves_nothing_running(cell, how) -> None:
    proc = subprocess.Popen(  # noqa: S603
        engine_hold.cell_command(["sleep", "60"], ("127.0.0.1", 9)),
        start_new_session=True,
        stdin=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 10
        while len(_alive(proc.pid)) < 3 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert len(_alive(proc.pid)) == 3  # the helper, its door, the program
        if how == "the group is stopped":
            os.killpg(proc.pid, signal.SIGTERM)  # what engines._signal sends
            assert proc.wait(10) == 128 + signal.SIGTERM
        else:
            proc.kill()
            assert proc.wait(10) == -signal.SIGKILL
        deadline = time.monotonic() + 10
        while _alive(proc.pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert _alive(proc.pid) == []
    finally:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)


# ── The setting ──────────────────────────────────────────────────────────────


def test_off_leaves_the_command_and_tries_nothing(monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "engine_hold", "off")
    monkeypatch.setattr(engine_hold, "_try", lambda: pytest.fail("tried with the hold off"))
    argv = ["nuclei", "-u", "http://t/"]
    assert engine_hold.command(argv, "http://127.0.0.1:9") is argv
    assert engine_hold.holds() is False
    assert engine_hold.facts() == {"mode": "off", "works": None, "why": ""}


def test_where_the_host_refuses_auto_runs_as_before_and_required_does_not_run(
    monkeypatch,
) -> None:
    refused = engine_hold.Tried(False, "engine_cell: no cell on this host: [Errno 1] refused")
    monkeypatch.setattr(engine_hold, "_try", lambda: refused)
    argv = ["nuclei", "-u", "http://t/"]
    assert engine_hold.command(argv, "http://127.0.0.1:9") is argv
    assert engine_hold.holds() is False

    monkeypatch.setattr(get_settings(), "engine_hold", "required")
    with pytest.raises(engine_hold.Unavailable, match="does not allow it"):
        engine_hold.command(argv, "http://127.0.0.1:9")


def test_a_host_without_user_namespaces_is_told_apart(monkeypatch, tmp_path) -> None:
    """The helper says it could not make the cell (status 97) before it
    starts anything; the trial reads that as "this host does not allow it"."""
    fake = tmp_path / "engine_cell.py"
    fake.write_text(
        "import sys\n"
        "sys.stderr.write('engine_cell: no cell on this host: "
        "[Errno 1] Operation not permitted\\n')\n"
        "sys.exit(97)\n"
    )
    monkeypatch.setattr(engine_hold, "CELL", str(fake))
    tried = engine_hold.tried()
    assert tried.works is False
    assert tried.why == "engine_cell: no cell on this host: [Errno 1] Operation not permitted"
    # Tried once in a process, not at every engine start.
    monkeypatch.setattr(engine_hold, "_try", lambda: pytest.fail("tried again"))
    assert engine_hold.tried() is tried


def test_the_helper_refuses_arguments_it_does_not_understand() -> None:
    for argv in (["127.0.0.1:9", "sh"], ["nine", "--", "sh"], ["127.0.0.1:0", "--", "sh"]):
        done = _run([sys.executable, "-I", engine_hold.CELL, *argv])
        assert done.returncode == 96, argv


# ── The engines ──────────────────────────────────────────────────────────────


def _stand_in(tmp_path, name: str, body: str) -> str:
    fake = tmp_path / name
    fake.write_text("#!/usr/bin/env python3\n" + body)
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    return str(fake)


def test_nuclei_is_started_in_a_cell_and_the_run_says_so(cell, lab, tmp_path, monkeypatch) -> None:
    """NucleiEngine.run with a program in Nuclei's place that asks once
    through its proxy and once by itself: the first arrives, the second
    does not, and the result is marked as confined."""
    fake = _stand_in(
        tmp_path,
        "nuclei",
        "import json, socket, sys, urllib.request\n"
        "proxy, port = sys.argv[1], int(sys.argv[2])\n"
        "o = urllib.request.build_opener(urllib.request.ProxyHandler({'http': proxy}))\n"
        "o.open(f'http://localhost:{port}/through', timeout=10).read()\n"
        "try:\n"
        "    socket.create_connection(('127.0.0.1', port), timeout=3).close()\n"
        "    direct = 'reached'\n"
        "except OSError:\n"
        "    direct = 'refused'\n"
        "print(json.dumps({'template-id': 'example', 'info': {'name': 'direct ' + direct,"
        " 'severity': 'low'}, 'matched-at': f'http://localhost:{port}/x', 'host': 'localhost'}))\n",
    )
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "example.yaml").write_text(HTTP_TEMPLATE)
    engine = engines.NucleiEngine()
    monkeypatch.setattr(engine, "is_available", lambda: True)
    with ProxyThread(_ctx(lab)) as proxy:
        monkeypatch.setattr(engine, "command", lambda *a, **k: [fake, proxy.proxy_url, str(lab)])
        held = engine.run(
            f"http://localhost:{lab}", proxy.proxy_url, templates_dir=str(templates), timeout=30
        )
        assert [f.title for f in held.findings] == ["direct refused"], held.detail
        assert held.confined is True

        # With the hold off the same program reaches the server by itself.
        monkeypatch.setattr(get_settings(), "engine_hold", "off")
        free = engine.run(
            f"http://localhost:{lab}", proxy.proxy_url, templates_dir=str(templates), timeout=30
        )
        assert [f.title for f in free.findings] == ["direct reached"], free.detail
        assert free.confined is False
    assert _Lab.seen == ["/through", "/through"]


def test_required_and_refused_the_engines_do_not_start(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "engine_hold", "required")
    monkeypatch.setattr(engine_hold, "_try", lambda: engine_hold.Tried(False, "refused here"))
    started = tmp_path / "started"
    fake = _stand_in(tmp_path, "nuclei", f"open({str(started)!r}, 'w').write('x')\n")
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "example.yaml").write_text(HTTP_TEMPLATE)
    nuclei = engines.NucleiEngine()
    monkeypatch.setattr(nuclei, "is_available", lambda: True)
    monkeypatch.setattr(nuclei, "command", lambda *a, **k: [fake])
    result = nuclei.run("http://t.test", "http://127.0.0.1:1", templates_dir=str(templates))
    assert result.detail.startswith("not run — the engine hold is required")
    assert "refused here" in result.detail and not result.findings

    zap = engines.ZapEngine()
    monkeypatch.setattr(zap, "is_available", lambda: True)
    monkeypatch.setattr(zap, "command", lambda *a, **k: [fake])
    result = zap.run("http://t.test", "http://127.0.0.1:1", timeout=20)
    assert result.detail.startswith("not run — the engine hold is required")
    assert not started.exists()


# ── What an administrator is told ────────────────────────────────────────────


def test_the_system_check_says_which_it_is() -> None:
    row = system_check._hold({"mode": "auto", "works": True, "why": ""}, "", "hold")
    assert row.state == system_check.OK and "whose only way out is the scope proxy" in row.says

    row = system_check._hold({"mode": "auto", "works": False, "why": "refused"}, "", "hold")
    assert row.state == system_check.WARNING
    assert "told to send everything through the scope proxy and are not made to" in row.says
    assert "seccomp-chromium.json" in row.fix

    row = system_check._hold({"mode": "required", "works": False, "why": "refused"}, "", "hold")
    assert row.state == system_check.PROBLEM and "do not run" in row.says

    row = system_check._hold({"mode": "off", "works": None, "why": ""}, "", "hold")
    assert row.state == system_check.WARNING and "RS_ENGINE_HOLD=off" in row.says


def test_a_process_that_scans_logs_a_hold_it_does_not_have(monkeypatch) -> None:
    monkeypatch.setattr(engine_hold, "_try", lambda: engine_hold.Tried(True))
    assert not [w for w in system_check.egress_warnings() if "ENGINE_HOLD" in w or "hold" in w]

    monkeypatch.setattr(get_settings(), "engine_hold", "off")
    assert any(w.startswith("RS_ENGINE_HOLD=off") for w in system_check.egress_warnings())

    monkeypatch.setattr(get_settings(), "engine_hold", "auto")
    engine_hold.reset()
    monkeypatch.setattr(engine_hold, "_try", lambda: engine_hold.Tried(False, "refused"))
    said = [w for w in system_check.egress_warnings() if "engine hold" in w]
    assert len(said) == 1 and "are not made to" in said[0] and "refused" in said[0]
