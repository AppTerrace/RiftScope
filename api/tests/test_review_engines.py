"""The external engines held to the plan: which Nuclei templates may run and
what Nuclei is handed, how its process is started, what of its output is kept
and how it is read, and when a run that ended by itself is still not a whole
one. Nuclei itself is never run here — a program stands in for it, started
the way the real one is (CI runs the real one: .github/smoke-nuclei)."""

import dataclasses
import io
import json
import os
import sys
import tarfile
import textwrap
import time
import zipfile
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import ClassVar

import pytest

from app.config import get_settings
from app.enums import ScanEngine, ScanIntensity, ScanProfile, Severity
from app.enums import TestClass as _TC
from app.models import Target
from app.scanning import engines, nuclei, nuclei_screen, runner
from app.scanning.engines import EngineResult, NucleiEngine, absent_template_ids
from app.scanning.normalize import normalize
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.proxy_thread import ProxyThread
from app.scanning.settings import ScanSettings

BASE = """\
id: example-http
info:
  name: Example
  author: someone
  severity: info
"""
GET = BASE + 'http:\n  - method: GET\n    path:\n      - "{{BaseURL}}/"\n'
TCP = 'tcp:\n  - host:\n      - "10.0.0.5:5432"\n'
PROXY = "http://127.0.0.1:9"


def _template(name: str, block: str, **info: str) -> str:
    text = BASE.replace("example-http", name)
    for key, value in info.items():
        text = text.replace("  severity: info\n", f"  severity: info\n  {key}: {value}\n")
    return text + block


DELETE = _template("deletes", 'http:\n  - method: DELETE\n    path:\n      - "{{BaseURL}}/x"\n')
POST_RAW = _template(
    "default-login",
    "http:\n  - raw:\n      - |\n        POST /login HTTP/1.1\n        Host: {{Hostname}}\n\n"
    "        username=admin&password=admin\n",
)


# ── A program in Nuclei's place ──────────────────────────────────────────────

_PRELUDE = """\
#!PYTHON
import json, os, stat, sys, time
argv = sys.argv[1:]
def after(flag):
    return argv[argv.index(flag) + 1] if flag in argv else None
def stats(**counters):
    sys.stderr.write(json.dumps({k: str(v) for k, v in counters.items()}) + "\\n")
    sys.stderr.flush()
def result(**item):
    sys.stdout.write(json.dumps(item) + "\\n")
seen = {"argv": argv, "cwd": os.getcwd(), "env": dict(os.environ),
        "stdin": os.readlink("/proc/self/fd/0"), "own_session": os.getsid(0) == os.getpid(),
        "cwd_mode": stat.S_IMODE(os.stat(os.getcwd()).st_mode)}
given = after("-templates")
templates = {}
if given and os.path.isdir(given):
    for name in sorted(os.listdir(given)):
        with open(os.path.join(given, name), newline="") as fh:
            templates[name] = fh.read()
seen["templates_is_a_directory"] = bool(given) and os.path.isdir(given)
seen["templates"] = templates
for flag, key in (("-H", "headers"), ("-l", "targets")):
    path = after(flag)
    if path and os.path.isfile(path):
        with open(path) as fh:
            seen[key] = fh.read()
        seen[key + "_mode"] = stat.S_IMODE(os.stat(path).st_mode)
with open("DUMP/start.json", "w") as fh:
    json.dump(seen, fh)
"""
_USUAL = "stats(requests=3, templates=len(templates), errors=0)\n"


@pytest.fixture
def stand_in(tmp_path, monkeypatch):
    """Put a program named ``nuclei`` first on the PATH. It writes down how it
    was started, then does what ``body`` says (by default: a run that went
    well). Returns a function that installs it and one that reads what it
    wrote."""
    dump = tmp_path / "seen"
    dump.mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")

    def install(body: str = _USUAL) -> None:
        script = bindir / "nuclei"
        script.write_text(
            _PRELUDE.replace("PYTHON", sys.executable).replace("DUMP", str(dump))
            + textwrap.dedent(body)
        )
        script.chmod(0o755)

    def started() -> dict:
        return json.loads((dump / "start.json").read_text())

    install()
    return SimpleNamespace(install=install, started=started, dump=dump)


@pytest.fixture
def library(tmp_path):
    """A template library with one template that may always run."""
    lib = tmp_path / "library"
    lib.mkdir()
    (lib / "ok.yaml").write_text(GET)
    return lib


def _ctx(port: int = 9, *, destructive: bool = False) -> EgressContext:
    now = datetime.now(UTC)
    return EgressContext(
        allowed_hosts=frozenset({"127.0.0.1"}),
        allowed_ports=frozenset({port}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_private_ips=True,
        allow_destructive=destructive,
    )


class _Engine:
    """Stands in for an engine in the runner: it notes what it was called with
    and gives back a result."""

    engine = ScanEngine.NUCLEI

    def __init__(self, result: EngineResult | None = None, available: bool = True) -> None:
        self.result = result or EngineResult(ScanEngine.NUCLEI, True, [], "5 templates run", 40)
        self.available = available
        self.kwargs: dict = {}

    def is_available(self) -> bool:
        return self.available

    def run(self, base_url, proxy_url, **kwargs):
        self.kwargs = kwargs
        return self.result


def _run(monkeypatch, engine, **kwargs) -> dict:
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, engine)
    ctx = kwargs.pop("ctx", _ctx())
    _raw, report = runner._run_engines(
        [_TC.NUCLEI], "http://127.0.0.1:9", ctx, halt_check=lambda: False, **kwargs
    )
    return report["nuclei"]


# ── Which templates may run ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("block", "why"),
    [
        ('http:\n  - method: GET\n    path: ["{{BaseURL}}/"]\n', None),
        ('http:\n  - method: head\n    path: ["{{BaseURL}}/"]\n', None),
        ('http:\n  - method: OPTIONS\n    path: ["{{BaseURL}}/"]\n', None),
        (
            "http:\n  - raw:\n      - |\n        @timeout: 10s\n        GET /a HTTP/1.1\n"
            "        Host: {{Hostname}}\n",
            None,
        ),
        ('http:\n  - method: DELETE\n    path: ["{{BaseURL}}/api/users/1"]\n', "method"),
        ('http:\n  - method: PUT\n    path: ["{{BaseURL}}/x.txt"]\n    body: "x"\n', "method"),
        (
            "http:\n  - raw:\n      - |\n        POST /login HTTP/1.1\n        Host: {{Hostname}}\n"
            "\n        username=admin&password=admin\n",
            "method",
        ),
        # The second request of the block, and the second block of the template.
        (
            "http:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n"
            "      - |\n        PATCH /x HTTP/1.1\n        Host: {{Hostname}}\n",
            "method",
        ),
        (
            'http:\n  - method: GET\n    path: ["{{BaseURL}}/"]\n'
            '  - method: POST\n    path: ["{{BaseURL}}/"]\n',
            "method",
        ),
        # A method nobody can read ahead of the run is not known to be a GET.
        ('http:\n  - method: "{{verb}}"\n    path: ["{{BaseURL}}/"]\n', "method"),
        (
            "http:\n  - raw:\n      - |\n        {{verb}} / HTTP/1.1\n        Host: {{Hostname}}\n",
            "method",
        ),
        # Written out byte by byte: the first line need not be all of it.
        (
            "http:\n  - unsafe: true\n    raw:\n      - |\n        GET / HTTP/1.1\n"
            "        Host: {{Hostname}}\n",
            "method",
        ),
        ('http:\n  - path: ["{{BaseURL}}/"]\n', "unsure"),
        ("http:\n  - method: [GET, POST]\n", "unsure"),
        ("http: {method: GET}\n", "unsure"),
        # The same key twice: which one counts is the reader's choice.
        ('http:\n  - method: GET\n    method: DELETE\n    path: ["{{BaseURL}}/"]\n', "unsure"),
    ],
)
def test_a_template_is_held_to_get_head_and_options(block: str, why: str | None) -> None:
    expected = {
        None: None,
        "method": nuclei_screen.UNSAFE_METHOD,
        "unsure": nuclei_screen.UNSURE,
    }[why]
    assert nuclei_screen.refusal(BASE + block) == expected
    # With the destructive authorization the method is the scan's to send.
    if why == "method":
        assert nuclei_screen.refusal(BASE + block, allow_unsafe_methods=True) is None


@pytest.mark.parametrize(
    ("text", "why"),
    [
        (BASE + "self-contained: true\n" + GET[len(BASE) :], nuclei_screen.SELF_CONTAINED),
        (_template("tagged", GET[len(BASE) :], tags="cve,Intrusive,DoS"), nuclei_screen.MARKED),
        (_template("tagged", GET[len(BASE) :], tags="[tech, dos]"), nuclei_screen.MARKED),
        (
            BASE + 'http:\n  - method: GET\n    path: ["{{BaseURL}}/"]\n    fuzzing:\n'
            '      - part: query\n        type: postfix\n        fuzz: ["\'"]\n',
            nuclei_screen.MARKED,
        ),
        # A payload given as a file's name, and a helper that reads a file.
        (
            BASE + "http:\n  - method: GET\n    path: ['{{BaseURL}}/{{p}}']\n"
            "    payloads:\n      p: helpers/wordlists/paths.txt\n",
            nuclei_screen.HELPER_FILE,
        ),
        (
            BASE + "http:\n  - method: GET\n    path: ['{{BaseURL}}/?q={{file(\"x.txt\")}}']\n",
            nuclei_screen.HELPER_FILE,
        ),
        # Payloads written in the template itself need no file.
        (
            BASE + "http:\n  - method: GET\n    path: ['{{BaseURL}}/{{p}}']\n"
            "    payloads:\n      p:\n        - admin\n        - backup\n",
            None,
        ),
    ],
)
def test_templates_that_are_not_about_the_target_or_need_a_file_are_held_back(
    text: str, why: str | None
) -> None:
    assert nuclei_screen.refusal(text) == why
    # None of this is a matter of the method: the authorization changes nothing.
    assert nuclei_screen.refusal(text, allow_unsafe_methods=True) == why


def test_an_intrusive_template_runs_only_with_the_destructive_authorization(tmp_path) -> None:
    intrusive = _template("writes-a-file", GET[len(BASE) :], tags="cve,rce,Intrusive")
    assert nuclei_screen.refusal(intrusive) == nuclei_screen.INTRUSIVE
    assert nuclei_screen.refusal(intrusive, allow_unsafe_methods=True) is None
    # dos and fuzz are no scan's to run, whatever else the template is tagged.
    for tags in ("dos", "fuzz", "intrusive,dos", "[intrusive, fuzz]"):
        marked = _template("marked", GET[len(BASE) :], tags=tags)
        assert nuclei_screen.refusal(marked, allow_unsafe_methods=True) == nuclei_screen.MARKED

    (tmp_path / "intrusive.yaml").write_text(intrusive)
    (tmp_path / "ok.yaml").write_text(GET)
    plain = nuclei_screen.screen(str(tmp_path))
    assert plain.allowed_ids == ["example-http"]
    assert plain.held_ids == {"writes-a-file"}
    assert "1 are marked intrusive (this scan is not authorized for those)" in plain.note()
    authorized = nuclei_screen.screen(str(tmp_path), allow_unsafe_methods=True)
    assert authorized.allowed_ids == ["writes-a-file", "example-http"]
    assert authorized.note() == ""


def test_nuclei_is_told_to_leave_out_what_the_screen_held_back() -> None:
    def etags(cmd: list[str]) -> str:
        return cmd[cmd.index("-etags") + 1]

    assert etags(NucleiEngine().command("http://t/", PROXY, "/tpl")) == "intrusive,dos,fuzz"
    authorized = NucleiEngine().command("http://t/", PROXY, "/tpl", allow_intrusive=True)
    assert etags(authorized) == "dos,fuzz"
    assert "-dast=false" in authorized


def test_the_screen_says_what_it_held_back_and_why(tmp_path) -> None:
    (tmp_path / "ok.yaml").write_text(GET)
    (tmp_path / "delete.yaml").write_text(DELETE)
    (tmp_path / "login.yaml").write_text(POST_RAW)
    (tmp_path / "self.yaml").write_text(
        BASE.replace("example-http", "elsewhere") + "self-contained: true\n" + GET[len(BASE) :]
    )
    (tmp_path / "low.yaml").write_text(GET.replace("example-http", "other"))
    screened = nuclei_screen.screen(str(tmp_path))
    assert [os.path.basename(p) for p in screened.allowed] == ["low.yaml", "ok.yaml"]
    assert screened.allowed_ids == ["other", "example-http"]
    assert screened.held_ids == {"deletes", "default-login", "elsewhere"}
    note = screened.note()
    assert note.startswith("3 HTTP template(s) were not run: ")
    assert "2 send a request other than GET, HEAD or OPTIONS" in note
    assert "1 are self-contained" in note

    # A scan that reports High and Critical only is not told about the rest:
    # it never asked for what they would report.
    (tmp_path / "high.yaml").write_text(
        GET.replace("example-http", "serious").replace("severity: info", "severity: HIGH")
    )
    quick = nuclei_screen.screen(str(tmp_path), severities=frozenset({"high", "critical"}))
    assert quick.allowed_ids == ["serious"]
    assert quick.refused[nuclei_screen.BELOW_FLOOR] == 5
    assert quick.held_back == 0 and quick.note() == "" and quick.held_ids == set()


def test_the_destructive_authorization_reaches_nuclei_through_the_runner(
    stand_in, library, monkeypatch
) -> None:
    (library / "delete.yaml").write_text(DELETE)
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, NucleiEngine())

    def run(destructive: bool) -> tuple[dict, dict]:
        _raw, report = runner._run_engines(
            [_TC.NUCLEI],
            "http://127.0.0.1:9",
            _ctx(destructive=destructive),
            nuclei_templates_dir=str(library),
            halt_check=lambda: False,
        )
        return report["nuclei"], stand_in.started()

    entry, started = run(False)
    assert list(started["templates"].values()) == [GET]
    assert "1 send a request other than GET, HEAD or OPTIONS" in entry["held_back"]
    assert entry["held_back_templates"] == ["deletes"]
    # Both keys of the destructive authorization: the template runs.
    entry, started = run(True)
    assert sorted(started["templates"].values()) == sorted([GET, DELETE])
    assert "held_back" not in entry


def test_the_plan_says_what_holds_nuclei_to_safe_methods() -> None:
    target = Target(hostname="app.example", base_url="https://app.example")
    plain = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, target)
    assert "Non-destructive: GET/HEAD/OPTIONS only, all traffic scope-enforced" in plain.notes

    plan = build_plan(
        ScanProfile.FULL, ScanIntensity.PASSIVE, target, use_nuclei=True, nuclei_available=True
    )
    notes = "\n".join(plan.notes)
    # The promise the transport keeps is made for the built-in checks only…
    assert "GET/HEAD/OPTIONS only, all traffic scope-enforced" not in notes
    assert "the built-in checks send GET/HEAD/OPTIONS only" in notes
    # …and Nuclei's own note says what it rests on.
    assert "only templates whose requests are GET, HEAD or OPTIONS run" in notes
    assert "over HTTPS nothing below Nuclei can see a request's method" in notes

    destructive = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        target,
        destructive=True,
        use_nuclei=True,
        nuclei_available=True,
    )
    notes = "\n".join(destructive.notes)
    assert "templates that send POST, PUT, PATCH or DELETE run, and so do intrusive ones" in notes
    assert "only templates whose requests are GET" not in notes


# ── What Nuclei is handed ────────────────────────────────────────────────────


def test_a_line_break_in_a_file_name_hands_nuclei_nothing_but_the_template(
    stand_in, tmp_path
) -> None:
    """The library's own paths once went to Nuclei in a file, one a line: a
    harmless template named ``a<newline>b.yaml`` put the line ``…/a`` in it,
    the directory of a template the screen had refused."""
    lib = tmp_path / "lib"
    (lib / "a" / "more").mkdir(parents=True)
    (lib / "a" / "evil.yaml").write_text(GET.replace("example-http", "mixed") + TCP)
    (lib / "a" / "more" / "code.yaml").write_text("id: runs-code\ninfo:\n  name: c\ncode: []\n")
    (lib / "a\nb.yaml").write_text(GET)
    result = NucleiEngine().run("https://app.example", PROXY, templates_dir=str(lib))
    started = stand_in.started()
    # A directory of the run's own, with the one template that may run in it
    # under a name made here: no path of the library reaches Nuclei at all.
    assert started["templates_is_a_directory"]
    assert started["templates"] == {"t000001.yaml": GET}
    assert not any(str(lib) in arg for arg in started["argv"])
    assert not os.path.exists(started["argv"][started["argv"].index("-templates") + 1])
    assert result.template_ids == ("example-http",) and result.templates == 1
    assert result.held_back_templates == ("mixed",)


def test_nuclei_reads_the_bytes_that_were_screened(stand_in, tmp_path) -> None:
    lib = tmp_path / "lib"
    lib.mkdir()
    # Line ends and a signature comment as the library has them: kept as they are.
    text = GET.replace("\n", "\r\n") + "# digest: 4a0a0047:abc\r\n"
    (lib / "crlf.yaml").write_bytes(text.encode())
    NucleiEngine().run("https://app.example", PROXY, templates_dir=str(lib))
    assert stand_in.started()["templates"] == {"t000001.yaml": text}


def test_a_template_nuclei_complains_about_is_named_as_the_library_knows_it(
    stand_in, tmp_path
) -> None:
    lib = tmp_path / "lib"
    (lib / "http" / "cves").mkdir(parents=True)
    (lib / "http" / "cves" / "CVE-2024-0001.yaml").write_text(
        GET.replace("example-http", "CVE-2024-0001")
    )
    stand_in.install(
        """
        sys.stderr.write(f"[FTL] Could not run {given}/t000001.yaml: no such helper\\n")
        sys.exit(1)
        """
    )
    result = NucleiEngine().run("https://app.example", PROXY, templates_dir=str(lib))
    # Not the name the copy was given for this run, which nobody could look up.
    assert result.detail == (
        "nuclei exited with code 1: [FTL] Could not run CVE-2024-0001 (CVE-2024-0001.yaml): "
        "no such helper"
    )


@pytest.mark.parametrize("kind", ["zip", "tar.gz"])
def test_an_archive_with_a_control_character_in_a_file_name_is_refused(
    kind: str, tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(get_settings(), "offline_data_dir", str(tmp_path))
    entries = {"a/evil.yaml": GET + TCP, "a\nb.yaml": GET}
    buf = io.BytesIO()
    if kind == "zip":
        with zipfile.ZipFile(buf, "w") as zf:
            for name, text in entries.items():
                zf.writestr(name, text)
    else:
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, text in entries.items():
                member = tarfile.TarInfo(name)
                member.size = len(text.encode())
                tf.addfile(member, io.BytesIO(text.encode()))
    with pytest.raises(ValueError, match=r"control character \(a\?b\.yaml\)"):
        nuclei.store_uploaded_archive(buf.getvalue(), f"pack.{kind}")
    assert not os.path.exists(nuclei.uploaded_dir())  # nothing of it is kept


# ── The Nuclei process ───────────────────────────────────────────────────────


def test_nuclei_gets_nothing_of_this_process_but_a_path(stand_in, library, monkeypatch) -> None:
    monkeypatch.setenv("RS_SECRET_KEY", "not-for-nuclei")
    monkeypatch.setenv("RS_DATABASE_URL", "postgresql://not-for-nuclei")
    result = NucleiEngine().run(
        "https://app.example",
        PROXY,
        templates_dir=str(library),
        auth_headers={"Cookie": "sid=SESSION-SECRET", "Authorization": "Bearer TOKEN-SECRET"},
        user_agent="RiftScope-Test/1.0 (+ops@example, authorized)",
    )
    assert result.detail == "1 templates run" and not result.incomplete
    started = stand_in.started()
    env = started["env"]
    assert "RS_SECRET_KEY" not in env and "RS_DATABASE_URL" not in env
    assert set(env) <= {
        "PATH",
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "LANG",
        "TMPDIR",
        "LC_CTYPE",  # the interpreter of the stand-in may set this itself
    }
    # Its home, its temporary files and its working directory are the run's
    # own, which is this user's alone and is gone with the run.
    work = started["cwd"]
    assert env["HOME"].startswith(work) and env["TMPDIR"].startswith(work)
    assert started["cwd_mode"] == 0o700 and not os.path.exists(work)
    # Nothing to read on its standard input, and a process group of its own.
    assert started["stdin"] == "/dev/null" and started["own_session"] is True
    # The session is in a file only this user can read, not in the process list.
    assert not any("SECRET" in arg for arg in started["argv"])
    assert started["headers_mode"] == 0o600
    assert started["headers"].splitlines() == [
        "Cookie: sid=SESSION-SECRET",
        "Authorization: Bearer TOKEN-SECRET",
        "User-Agent: RiftScope-Test/1.0 (+ops@example, authorized)",
    ]
    header_file = started["argv"][started["argv"].index("-H") + 1]
    assert os.path.dirname(header_file) == work


def test_a_header_that_cannot_be_one_line_is_not_written_and_is_said(stand_in, library) -> None:
    result = NucleiEngine().run(
        "https://app.example",
        PROXY,
        templates_dir=str(library),
        auth_headers={"X-Tenant": "7", "Cookie": "sid=1\r\nHost: other.example"},
    )
    assert stand_in.started()["headers"] == "X-Tenant: 7\n"
    assert "a line break in it would read as a second header: Cookie" in result.incomplete


def test_the_time_limit_stops_nuclei_and_what_it_started(stand_in, library, tmp_path) -> None:
    child = tmp_path / "child"
    stand_in.install(
        f"""
        import subprocess
        p = subprocess.Popen(["sleep", "60"])
        with open({str(child)!r}, "w") as fh:
            fh.write(str(p.pid))
        result(**{{"template-id": "kept", "info": {{"name": "Kept"}}, "matched-at": "http://t/"}})
        sys.stdout.flush()
        time.sleep(60)
        """
    )
    started = time.monotonic()
    result = NucleiEngine().run("https://app.example", PROXY, templates_dir=str(library), timeout=1)
    assert time.monotonic() - started < 20
    assert result.timed_out and [f.title for f in result.findings] == ["Kept"]
    pid = int(child.read_text())
    for _ in range(50):  # the signal is sent; the process goes a moment later
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        raise AssertionError("the process Nuclei started is still running")


# ── Runs that read as complete ───────────────────────────────────────────────


def test_a_run_whose_requests_all_failed_is_not_a_whole_run(stand_in, library, monkeypatch) -> None:
    stand_in.install("stats(requests=300, total=300, percent=100, templates=1, errors=300)\n")
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, NucleiEngine())
    results: dict = {}
    _raw, report = runner._run_engines(
        [_TC.NUCLEI],
        "http://127.0.0.1:9",
        _ctx(),
        nuclei_templates_dir=str(library),
        halt_check=lambda: False,
        results=results,
    )
    entry = report["nuclei"]
    assert results["nuclei"].errors == 300 and entry["errors"] == 300
    assert entry["requests"] == 300 and entry["templates"] == 1
    assert entry["incomplete"] == "300 of its 300 requests failed"
    assert entry["detail"] == "1 templates run; 300 of its 300 requests failed"
    # Partial, so that what Nuclei found before is not read as gone.
    assert entry["partial"] is True and not runner._engine_ran_fully(entry)
    assert runner._engine_partial_reason("nuclei", entry) == (
        "the nuclei engine did not see everything: 300 of its 300 requests failed"
    )


def test_a_run_the_scope_proxy_refused_is_not_a_whole_run(stand_in, library, monkeypatch) -> None:
    stand_in.install(
        """
        import socket
        from urllib.parse import urlsplit
        proxy = urlsplit(after("-proxy"))
        for _ in range(5):
            with socket.create_connection((proxy.hostname, proxy.port), timeout=5) as s:
                s.sendall(b"CONNECT 127.0.0.1:1 HTTP/1.1\\r\\nHost: 127.0.0.1:1\\r\\n\\r\\n")
                assert b" 403 " in s.recv(200)
        stats(requests=5, total=5, percent=100, templates=1, errors=0)
        """
    )
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, NucleiEngine())
    _raw, report = runner._run_engines(
        [_TC.NUCLEI],
        "http://127.0.0.1:9",
        _ctx(),
        nuclei_templates_dir=str(library),
        halt_check=lambda: False,
    )
    entry = report["nuclei"]
    assert entry["refused"] == 5 and entry["requests"] == 5
    assert not runner._engine_ran_fully(entry) and entry["partial"] is True
    assert "the scope proxy refused or could not deliver 5 of its 5 requests" in entry["detail"]


def test_counts_that_say_an_engine_saw_little() -> None:
    whole = {"available": True, "detail": "120 templates run", "requests": 300, "templates": 120}
    assert runner._engine_ran_fully(whole)
    assert runner._engine_ran_fully({**whole, "errors": 149, "refused": 3})
    # Half of what it sent, or more, failed or was refused.
    assert not runner._engine_ran_fully({**whole, "errors": 150})
    assert not runner._engine_ran_fully({**whole, "refused": 300, "refused_example": "x"})
    assert not runner._engine_ran_fully({**whole, "refused": 100, "unreachable": 50})
    # Templates were to run and nothing was asked of the target.
    nothing = {**whole, "requests": 0}
    assert not runner._engine_ran_fully(nothing)
    assert runner._engine_partial_reason("nuclei", nothing) == (
        "the nuclei engine did not see everything: it sent no request, though 120 "
        "template(s) were to run"
    )
    # An engine that does not count its requests is judged by the proxy's count.
    zap = {"available": True, "detail": "", "proxied": 10, "refused": 5}
    assert not runner._engine_ran_fully(zap) and runner._engine_ran_fully({**zap, "refused": 4})
    # No counts at all say nothing either way.
    assert runner._engine_ran_fully({"available": True, "detail": "", "requests": 0})


def test_an_engine_the_plan_names_and_the_run_lacks_is_not_a_silent_skip(monkeypatch) -> None:
    entry = _run(monkeypatch, _Engine(available=False))
    assert entry["available"] is False
    assert runner._engine_partial_reason("nuclei", entry) == (
        "the nuclei engine could not run: nuclei is not installed on this host"
    )
    # The binary is there and no template is.
    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    entry = _run(monkeypatch, NucleiEngine())
    assert runner._engine_partial_reason("nuclei", entry).startswith(
        "the nuclei engine could not run: no Nuclei templates available"
    )


def test_nuclei_loading_fewer_templates_than_it_was_handed_is_said(
    stand_in, library, monkeypatch
) -> None:
    (library / "second.yaml").write_text(GET.replace("example-http", "second"))
    (library / "third.yaml").write_text(GET.replace("example-http", "third"))
    stand_in.install("stats(requests=9, templates=2, errors=0)\n")
    result = NucleiEngine().run("https://app.example", PROXY, templates_dir=str(library))
    assert result.templates == 3 and result.detail == "2 templates run"
    assert result.incomplete == "Nuclei loaded 2 of the 3 templates it was handed"
    entry = _run(monkeypatch, _Engine(result))
    assert entry["partial"] is True and not runner._engine_ran_fully(entry)
    assert entry["detail"] == ("2 templates run; Nuclei loaded 2 of the 3 templates it was handed")


def _info(**fields: object) -> str:
    """A GET template whose ``info`` is exactly ``fields``."""
    lines = "".join(f"  {key}: {value}\n" for key, value in fields.items())
    return "id: example-http\ninfo:\n" + lines + GET[len(BASE) :]


@pytest.mark.parametrize(
    ("text", "loads"),
    [
        (_info(name="Example", author="someone", severity="info"), True),
        # A severity may be left out; given, it is one Nuclei knows, in any case.
        (_info(name="Example", author="someone"), True),
        (_info(name="Example", author="someone", severity="HIGH"), True),
        (_info(name="Example", author="someone", severity="unknown"), True),
        (_info(name="Example", author="[a, b]"), True),
        (_info(name="Example", author="someone", severity="urgent"), False),
        (_info(name="Example", author="someone", severity='""'), False),
        (_info(name="Example", severity="low"), False),
        (_info(author="someone", severity="low"), False),
        (_info(name='""', author="someone"), False),
        (_info(name="Example", author='""'), False),
        ("id: example-http\n" + GET[len(BASE) :], False),
        # An id of letters and digits joined by single hyphens or underscores.
        (GET.replace("example-http", "Has_Under-9"), True),
        (GET.replace("example-http", "has.dot"), False),
        (GET.replace("example-http", '"has space"'), False),
        (GET.replace("example-http", "ends-"), False),
    ],
)
def test_a_template_nuclei_would_not_load_is_left_out_and_said(text: str, loads: bool) -> None:
    """What Nuclei 3.11.1 does with each of these was tried: it loads the
    first group and, silently, none of the second."""
    assert nuclei_screen.refusal(text) == (None if loads else nuclei_screen.NOT_LOADABLE)


def test_one_template_runs_for_an_id_and_the_run_is_whole(stand_in, tmp_path, monkeypatch) -> None:
    """Nuclei loads one of the templates that share an id, and its count of
    templates is then lower than the files it was handed: every run of a
    library with one such pair read as a run that had not loaded everything."""
    lib = tmp_path / "lib"
    (lib / "custom").mkdir(parents=True)
    (lib / "a.yaml").write_text(GET)
    (lib / "custom" / "copy.yaml").write_text(GET.replace('"{{BaseURL}}/"', '"{{BaseURL}}/other"'))
    (lib / "other.yaml").write_text(GET.replace("example-http", "other"))
    (lib / "no-author.yaml").write_text(_info(name="Example").replace("example-http", "unsigned"))
    result = NucleiEngine().run("https://app.example", PROXY, templates_dir=str(lib))
    started = stand_in.started()
    # The first in the library's order is the one handed over, with the other
    # id's template: as many files as Nuclei will say it loaded.
    assert sorted(started["templates"].values()) == sorted(
        [GET, GET.replace("example-http", "other")]
    )
    assert result.templates == 2 and result.template_ids == ("example-http", "other")
    assert result.detail == "2 templates run" and not result.incomplete
    assert "1 have the id of another template that runs" in result.held_back
    assert "1 lack what Nuclei requires of a template" in result.held_back
    # The id itself ran: only the template Nuclei would not load is held back.
    assert result.held_back_templates == ("unsigned",)
    entry = _run(monkeypatch, _Engine(result))
    assert runner._engine_ran_fully(entry) and "partial" not in entry


# ── Output ───────────────────────────────────────────────────────────────────


def _line(**over) -> str:
    item = {
        "template-id": "CVE-2021-41773",
        "info": {
            "name": "Apache Path Traversal",
            "severity": "critical",
            "classification": {
                "cwe-id": ["cwe-22"],
                "cve-id": ["cve-2021-41773"],
                "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "cvss-score": 7.5,
            },
        },
        "host": "https://app.example",
        "matched-at": "https://app.example/cgi-bin/.%2e/etc/passwd",
    }
    item.update(over)
    return json.dumps(item)


@pytest.mark.parametrize(
    "odd",
    [
        _line(info=None),
        _line(info="x"),
        _line(info={"name": "x", "classification": "none"}),
        _line(info={"name": "x", "classification": {"cwe-id": [None]}}),
        _line(info={"name": None, "severity": None, "reference": 5, "description": 7}),
        _line(**{"matched-at": 5}),
        _line(**{"extracted-results": "not a list", "matcher-name": 3}),
    ],
)
def test_one_odd_result_does_not_lose_the_others(odd: str) -> None:
    kept = _line(**{"template-id": "kept"})
    found = NucleiEngine().parse("\n".join([kept, odd, kept]))
    assert len(found) == 3
    assert [f.param for f in found][::2] == ["kept", "kept"]
    # What could not be read is left empty, not invented.
    assert found[1].cwe in ("CWE-22", "CWE-0") and found[1].endpoint.startswith("/")


def test_a_result_that_cannot_be_read_at_all_is_counted_not_fatal(monkeypatch) -> None:
    def broken(item):
        if item.get("template-id") == "odd":
            raise KeyError("a shape nobody expected")
        return real(item)

    real = engines._finding_of
    monkeypatch.setattr(engines, "_finding_of", broken)
    output = engines._NucleiOutput(None)
    for text in (_line(), _line(**{"template-id": "odd"}), _line()):
        output.line(text)
    assert len(output.findings) == 2 and output.unread == 1
    assert output.gaps() == ["1 of its result lines could not be read"]


def test_what_a_result_says_is_read_for_what_it_is() -> None:
    def one(**over):
        return NucleiEngine().parse(_line(**over))[0]

    # A CWE given as a string is the CWE, not its first letter.
    assert one(info={"name": "x", "classification": {"cwe-id": "CWE-79"}}).cwe == "CWE-79"
    assert one(info={"name": "x", "classification": {"cwe-id": ["cwe-79,cwe-80"]}}).cwe == "CWE-79"
    assert one(info={"name": "x", "classification": {"cwe-id": [None]}}).cwe == "CWE-0"
    # A result that names only a host and a port is at the root, not at "8443".
    host_only = NucleiEngine().parse(
        json.dumps({"template-id": "t", "info": {"name": "n"}, "host": "app.example:8443"})
    )[0]
    assert host_only.endpoint == "/" and host_only.evidence == "Matched at app.example:8443"
    # A template without a description still gets one that says where it is from.
    assert one().description == "The Nuclei template CVE-2021-41773 matched."
    assert one(info={"name": "x", "description": " Reads any file. "}).description == (
        "Reads any file."
    )
    assert one(info=None).title == "CVE-2021-41773"


def test_evidence_is_text_a_person_can_read() -> None:
    found = NucleiEngine().parse(
        _line(
            **{
                "matcher-name": "passwd-file",
                "extracted-results": ["root:x:0:0", "daemon:x:1:1"],
                "matched-at": "https://app.example/cgi-bin/x?file=/etc/passwd",
                "request": "GET / HTTP/1.1\r\nCookie: sid=SESSION-SECRET\r\n\r\n",
            }
        )
    )[0]
    assert found.evidence.splitlines() == [
        "Matched at https://app.example/cgi-bin/x?file=/etc/passwd",
        "Matcher: passwd-file",
        "Extracted: root:x:0:0; daemon:x:1:1",
    ]
    assert "[" not in found.evidence and "SESSION-SECRET" not in found.evidence
    # A template that gives a score and no vector: the score is not lost.
    scored = NucleiEngine().parse(
        _line(info={"name": "x", "classification": {"cvss-score": "9.8"}})
    )[0]
    assert scored.cvss_vector == ""
    assert "CVSS score 9.8, as the template gives it" in scored.evidence
    assert "CVSS score" not in NucleiEngine().parse(_line())[0].evidence  # it has a vector


def test_a_made_up_value_in_the_matched_address_does_not_refile_the_finding() -> None:
    def at(url: str):
        raw = NucleiEngine().parse(_line(**{"template-id": "open-redirect", "matched-at": url}))[0]
        return raw, normalize(raw, "11111111-1111-1111-1111-111111111111")

    first, a = at("https://app.example/redirect?url=https://x.test/&r=2xKq9")
    second, b = at("https://app.example/redirect?url=https://x.test/&r=8Lm3Z")
    assert first.endpoint == second.endpoint == "/redirect"
    assert a.fingerprint == b.fingerprint
    # The whole address is still there to read.
    assert "r=2xKq9" in first.evidence and "r=8Lm3Z" in second.evidence


def test_results_are_read_as_they_arrive_and_no_more_than_a_run_may_hand_back(
    stand_in, library, monkeypatch
) -> None:
    monkeypatch.setattr(engines, "MAX_NUCLEI_FINDINGS", 3)
    monkeypatch.setattr(engines, "MAX_OUTPUT_LINE", 2000)
    stand_in.install(
        """
        for n in range(5):
            result(**{"template-id": f"t{n}", "info": {"name": f"T{n}"}, "matched-at": "http://t/"})
        # A result with a response in it, far longer than a line may be.
        result(**{"template-id": "big", "info": {"name": "Big"}, "response": "A" * 50000})
        for n in range(700):
            sys.stderr.write(f"[INF] line {n}\\n")
        stats(requests=10, templates=1, errors=0)
        """
    )
    held: dict = {}
    real_wait = engines._wait

    def wait(*args, **kwargs):
        held["stdout"], held["stderr"], reason = real_wait(*args, **kwargs)
        return held["stdout"], held["stderr"], reason

    monkeypatch.setattr(engines, "_wait", wait)
    result = NucleiEngine().run("https://app.example", PROXY, templates_dir=str(library))
    assert [f.title for f in result.findings] == ["T0", "T1", "T2"]
    assert result.incomplete == (
        "it reported 5 results, of which the first 3 are kept; "
        "1 of its result lines could not be read"
    )
    # Nothing of the results is held to be parsed afterwards, and of the rest
    # only the end.
    assert held["stdout"] == ""
    kept = held["stderr"].splitlines()
    assert len(kept) == engines.KEPT_OUTPUT_LINES and kept[-2] == "[INF] line 699"
    assert result.requests == 10  # the stats line, read as it came


def test_a_line_longer_than_allowed_is_cut_and_the_next_one_is_whole() -> None:
    stream = io.StringIO("short\n" + "x" * 25 + "\nnext\n" + "y" * 10 + "\nlast")
    assert list(engines._lines(stream, 10)) == ["short\n", "x" * 10, "next\n", "y" * 10, "last"]


def test_nuclei_is_asked_to_leave_the_request_and_response_out_of_its_results() -> None:
    cmd = NucleiEngine().command("http://t/", PROXY, "/tpl")
    assert "-omit-raw" in cmd and "-omit-template" in cmd
    # None of the flags that reach beyond the scope proxy or run code.
    assert not {"-lna", "-nss", "-ev", "-lfa", "-code", "-headless", "-dast"} & set(cmd)


# ── The templates a run used ─────────────────────────────────────────────────


def test_findings_of_templates_that_were_not_in_the_run() -> None:
    ran = ["tech-detect", "exposed-panel", "CVE-2021-41773"]
    params = [
        "tech-detect:nginx",
        "exposed-panel",
        "CVE-2020-0001",  # no longer in the library
        "old-check:version",
        "old-check:banner",
        "",
        None,
    ]
    assert absent_template_ids(params, ran) == ["CVE-2020-0001", "old-check"]
    assert absent_template_ids(params, []) == [
        "CVE-2020-0001",
        "exposed-panel",
        "old-check",
        "tech-detect",
    ]
    assert absent_template_ids([], ran) == []


def test_a_run_knows_its_templates_and_the_coverage_does_not_list_them(
    stand_in, library, monkeypatch
) -> None:
    (library / "second.yaml").write_text(GET.replace("example-http", "second"))
    (library / "delete.yaml").write_text(DELETE)
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, NucleiEngine())
    results: dict = {}
    _raw, report = runner._run_engines(
        [_TC.NUCLEI],
        "http://127.0.0.1:9",
        _ctx(),
        nuclei_templates_dir=str(library),
        halt_check=lambda: False,
        results=results,
    )
    assert results["nuclei"].template_ids == ("example-http", "second")
    # A library holds thousands: their ids are the run's, not the stored entry's.
    assert "template_ids" not in report["nuclei"] and report["nuclei"]["templates"] == 2
    assert "example-http" not in json.dumps(report)
    assert absent_template_ids(["deletes:x", "second"], results["nuclei"].template_ids) == [
        "deletes"
    ]


# ── Plan values ──────────────────────────────────────────────────────────────


def test_the_plans_timeout_severity_and_user_agent_reach_nuclei(
    stand_in, library, monkeypatch
) -> None:
    (library / "high.yaml").write_text(
        GET.replace("example-http", "serious").replace("severity: info", "severity: high")
    )
    (library / "none.yaml").write_text(
        GET.replace("example-http", "unrated").replace("  severity: info\n", "")
    )
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, NucleiEngine())

    def run(**plan) -> tuple[dict, list[str]]:
        runner._run_engines(
            [_TC.NUCLEI],
            "http://127.0.0.1:9",
            _ctx(),
            nuclei_templates_dir=str(library),
            halt_check=lambda: False,
            user_agent="RiftScope-Scanner/1.0 (+soc@example)",
            **plan,
        )
        started = stand_in.started()
        return started, started["argv"]

    started, argv = run(request_timeout=21.5, severity_floor=Severity.HIGH)
    assert argv[argv.index("-timeout") + 1] == "22"  # whole seconds, never fewer
    assert argv[argv.index("-severity") + 1] == "high,critical"
    # Only what the profile reports is handed over to begin with.
    assert list(started["templates"].values()) == [(library / "high.yaml").read_text()]
    assert started["headers"] == "User-Agent: RiftScope-Scanner/1.0 (+soc@example)\n"

    # A scan that reports everything: every template runs, one that names no
    # severity included, and Nuclei is given no list of severities to drop by.
    started, argv = run(severity_floor=Severity.INFO)
    assert "-severity" not in argv and len(started["templates"]) == 3
    assert argv[argv.index("-timeout") + 1] == "8"  # the built-in timeout


def test_a_user_agent_among_the_targets_own_headers_is_the_one_sent(stand_in, library) -> None:
    NucleiEngine().run(
        "https://app.example",
        PROXY,
        templates_dir=str(library),
        auth_headers={"user-agent": "Agreed-With-The-Client/2"},
        user_agent="RiftScope/0.1",
    )
    assert stand_in.started()["headers"] == "user-agent: Agreed-With-The-Client/2\n"


def test_an_approved_function_under_an_excluded_path_is_not_an_engines_address(
    monkeypatch,
) -> None:
    scoped = [{"path": "/api/a"}, {"path": "/admin/users"}, {"path": "/api/b/{id}"}]
    assert runner.engine_urls("https://app.example", scoped, ("/admin/",)) == [
        "https://app.example/api/a",
        "https://app.example/api/b",
    ]
    # Whatever the caller hands over, the runner leaves such an address out
    # and says so in the engine's coverage.
    engine = _Engine()
    entry = _run(
        monkeypatch,
        engine,
        urls=runner.engine_urls("https://app.example", scoped),
        excluded_paths=("/admin/",),
    )
    assert engine.kwargs["urls"] == ["https://app.example/api/a", "https://app.example/api/b"]
    assert entry["detail"] == (
        "5 templates run; 1 approved function address(es) under an excluded path were "
        "not handed over"
    )
    assert runner._engine_ran_fully(entry)  # left out on purpose, not a run cut short


def test_the_cap_on_an_engines_addresses_is_said_in_its_coverage(monkeypatch) -> None:
    many = [{"path": f"/p{n}"} for n in range(runner.MAX_ENGINE_URLS + 20)]
    urls = runner.engine_urls("https://a.test", [*many, {"path": "/p1"}])
    assert len(urls) == runner.MAX_ENGINE_URLS and urls.cut == 20  # type: ignore[attr-defined]
    engine = _Engine()
    entry = _run(monkeypatch, engine, urls=urls)
    assert len(engine.kwargs["urls"]) == runner.MAX_ENGINE_URLS
    assert entry["detail"] == (
        "5 templates run; 20 more approved function address(es) were not handed over: an "
        "engine is given 50 at most"
    )
    # A list that fits says nothing.
    assert _run(monkeypatch, _Engine(), urls=urls[:3])["detail"] == "5 templates run"


def test_the_scope_proxy_is_told_the_excluded_paths_when_it_takes_them(monkeypatch) -> None:
    seen: dict = {}

    class Taught(ProxyThread):
        def __init__(self, ctx, halt_check=None, resolver=None, excluded_paths=()):
            seen["excluded_paths"] = excluded_paths
            super().__init__(ctx, halt_check, resolver)

    monkeypatch.setattr(runner, "ProxyThread", Taught)
    _run(monkeypatch, _Engine(), excluded_paths=("/admin/",))
    assert seen["excluded_paths"] == ("/admin/",)

    class Untaught(ProxyThread):
        def __init__(self, ctx, halt_check=None, resolver=None):
            seen["untaught"] = True
            super().__init__(ctx, halt_check, resolver)

    monkeypatch.setattr(runner, "ProxyThread", Untaught)
    entry = _run(monkeypatch, _Engine(), excluded_paths=("/admin/",))
    assert seen["untaught"] and entry["detail"] == "5 templates run"


def test_the_plan_says_what_nuclei_may_send_and_what_binds_it() -> None:
    cfg = ScanSettings(nuclei_rate_limit=20, nuclei_timeout_seconds=3600)
    target = Target(hostname="app.example", base_url="https://app.example")
    base = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, target, settings=cfg)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        target,
        settings=cfg,
        use_nuclei=True,
        nuclei_available=True,
    )
    # Nuclei keeps to the plan's own rate (Passive: 2 a second), under its
    # setting as a ceiling: a plan approved at 2 is not one that sends 20.
    assert plan.rate_per_second == 2 and plan.nuclei_rate_limit == 2
    # The estimate holds all Nuclei may send, not a token figure beside it.
    assert plan.estimated_requests == base.estimated_requests + 2 * 3600
    note = next(n for n in plan.notes if n.startswith("Nuclei: template-driven"))
    assert "at 2 requests/second (about 7,200 requests)" in note
    assert "Counted against this plan's request budget of 50,000" in note
    assert not any("below 1 request/second" in n for n in plan.notes)
    assert not any("Nuclei rate capped" in n for n in plan.notes)

    # The setting is a ceiling, not a rate of its own.
    held = build_plan(
        ScanProfile.FULL,
        ScanIntensity.THOROUGH,
        target,
        settings=ScanSettings(nuclei_rate_limit=3),
        use_nuclei=True,
        nuclei_available=True,
    )
    assert held.rate_per_second == 8 and held.nuclei_rate_limit == 3
    # A plan slower than Nuclei can go says so.
    crawl_slow = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        target,
        settings=cfg,
        use_nuclei=True,
        nuclei_available=True,
        rate_per_second=0.5,
    )
    assert crawl_slow.nuclei_rate_limit == 1
    assert (
        "Nuclei cannot go below 1 request/second: it runs at 1, above this plan's rate of "
        "0.5 — leave Nuclei out if that is too fast for this target"
    ) in crawl_slow.notes

    slow = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        Target(
            hostname="app.example",
            base_url="https://app.example",
            scan_settings={"max_rate_per_second": 0.2},
        ),
        settings=cfg,
        use_nuclei=True,
        nuclei_available=True,
    )
    assert slow.nuclei_rate_limit == 1 and slow.estimated_requests == base.estimated_requests + 3600
    assert (
        "Nuclei cannot go below 1 request/second: it runs at 1, above this target's "
        "ceiling of 0.2 — leave Nuclei out if that is too fast for this target"
    ) in slow.notes


# ── Authenticated runs ───────────────────────────────────────────────────────


def test_what_the_session_says_about_an_engines_credentials_is_in_its_coverage(
    monkeypatch,
) -> None:
    note = "the engine was given the session as it stood when it started; it is not renewed"
    auth = SimpleNamespace(engine_credentials_note=lambda: note)
    entry = _run(monkeypatch, _Engine(), auth=auth, auth_headers={"Cookie": "sid=1"})
    assert entry["detail"] == f"5 templates run; {note}"
    # A note is not the engine's own account: whatever it says, the run is
    # read by what the engine said.
    stopped = SimpleNamespace(engine_credentials_note=lambda: "stopped being valid after 1 h")
    entry = _run(monkeypatch, _Engine(), auth=stopped, auth_headers={"Cookie": "sid=1"})
    assert runner._engine_ran_fully(entry) and not runner._engine_partial_reason("nuclei", entry)
    # A session with nothing to say, one that predates the question, and a
    # scan without a session at all.
    for quiet in (SimpleNamespace(engine_credentials_note=lambda: ""), SimpleNamespace(), None):
        entry = _run(monkeypatch, _Engine(), auth=quiet, auth_headers={"Cookie": "sid=1"})
        assert entry["detail"] == "5 templates run"
    assert _run(monkeypatch, _Engine(), auth=auth)["detail"] == "5 templates run"


# ── The run's rate and budget bind an engine ─────────────────────────────────


def test_nuclei_is_told_the_plans_rate_and_never_more_than_its_setting() -> None:
    from app.scanning.settings import nuclei_rate

    assert nuclei_rate(4.0, 20) == 4  # the review's run: approved at 4, sent at 20
    assert nuclei_rate(8.0, 3) == 3
    assert nuclei_rate(2.9, 20) == 2
    assert nuclei_rate(0.2, 20) == 1  # Nuclei takes no fewer than one


class _CountingProxy(ProxyThread):
    """The scope proxy as the runner starts it, noting what it was told."""

    told: ClassVar[dict] = {}

    def __init__(
        self, ctx, halt_check=None, resolver=None, excluded_paths=(), max_requests=None, rate=None
    ) -> None:
        # Named one by one: the runner hands a proxy only what it takes by name.
        type(self).told = {
            k: v for k, v in (("max_requests", max_requests), ("rate", rate)) if v is not None
        }
        super().__init__(ctx, halt_check, resolver, excluded_paths, max_requests, rate)


def test_an_engine_is_held_to_what_is_left_of_the_request_budget(monkeypatch) -> None:
    monkeypatch.setattr(runner, "ProxyThread", _CountingProxy)
    spent: list[int] = []
    engine = _Engine()  # reports 40 requests of its own
    entry = _run(monkeypatch, engine, rate_limit=4, budget_left=lambda: 300, spent=spent.append)
    # The proxy lets through what is left and no more, at the rate the engine was told.
    assert _CountingProxy.told["max_requests"] == 300 and _CountingProxy.told["rate"] == 4.0
    assert engine.kwargs["rate_limit"] == 4
    # What the engine says it sent is counted against the run's budget.
    assert spent == [40]
    assert entry["detail"] == "5 templates run" and "over_budget" not in entry

    # A run with no budget tells the proxy none.
    _run(monkeypatch, _Engine(), budget_left=lambda: None)
    assert "max_requests" not in _CountingProxy.told


def test_an_engine_leaves_the_stages_after_it_their_share() -> None:
    """Found by the benchmark, on Gitea: ZAP's attack ran before the classes
    that need both keys and the input tests, was handed all that was left of
    the budget, and used it — fourteen findings of the stages after it were
    never looked for."""
    share = runner.engine_share
    # The plan expects 1,500 more of its own requests: an engine takes the rest.
    assert share(3000, estimated=3500, sent=2000) == 1500
    # An estimate above the budget (it is an upper bound): half each.
    assert share(3000, estimated=9000, sent=2000) == 1500
    assert share(3000, estimated=4800, sent=2000) == 1500
    # The built-in stages are done: all that is left is the engine's.
    assert share(3000, estimated=2000, sent=2000) == 3000
    assert share(3000, estimated=1200, sent=2000) == 3000
    # Nothing left, and a run with no budget.
    assert share(0, estimated=500, sent=5000) == 0
    assert share(None, estimated=500, sent=10) is None
    # A run where nothing follows the engines: no one to keep a share for.
    assert share(3000, estimated=9000, sent=2000, more_follows=False) == 3000
    assert share(None, estimated=9000, sent=2000, more_follows=False) is None


def test_an_engine_is_not_started_when_the_budget_is_spent(monkeypatch) -> None:
    engine = _Engine()
    spent: list[int] = []
    entry = _run(monkeypatch, engine, budget_left=lambda: 0, spent=spent.append)
    assert engine.kwargs == {}  # never run
    assert entry["detail"] == "not run — the request budget was reached"
    assert entry["cut_short"] and entry["findings"] == 0
    assert spent == []


def test_requests_the_budget_refused_are_said_and_what_was_asked_is_logged(monkeypatch) -> None:
    """An engine that asks for more than is left: the proxy refuses the rest,
    the coverage says how many, and everything asked for reaches the request
    log — let through or not."""
    import http.server
    import threading

    import httpx

    class _Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    class _Asks(_Engine):
        def run(self, base_url, proxy_url, **kwargs):
            with httpx.Client(proxy=proxy_url, trust_env=False, timeout=5) as c:
                self.statuses = [
                    c.get(f"http://localhost:{port}/p{n}?token=s3cret").status_code
                    for n in range(5)
                ]
            return EngineResult(ScanEngine.NUCLEI, True, [], "5 templates run")

    engine = _Asks()
    logged: list = []
    spent: list[int] = []
    try:
        entry = _run(
            monkeypatch,
            engine,
            ctx=dataclasses.replace(_ctx(port), allowed_hosts=frozenset({"localhost"})),
            budget_left=lambda: 3,
            spent=spent.append,
            record=lambda name, asked: logged.append((name, asked)),
        )
    finally:
        server.shutdown()
        server.server_close()
    assert engine.statuses == [200, 200, 200, 403, 403]
    assert entry["over_budget"] == 2
    assert (
        "the scan's request budget was used up: 2 of its requests were not sent"
        in (entry["incomplete"])
    )
    assert entry.get("partial") is True
    # Out of budget is not out of scope: nothing was "refused" by the policy.
    assert "refused" not in entry
    # The engine counts nothing itself here: what the proxy let through is what it sent.
    assert spent == [3]
    [(name, asked)] = logged
    assert name == "nuclei"
    assert [(a.method, a.allowed) for a in asked] == [("GET", True)] * 3 + [("GET", False)] * 2
    assert asked[0].url == f"http://localhost:{port}/p0?token=s3cret"
    assert asked[3].reasons == ("the scan's request budget is used up",)
