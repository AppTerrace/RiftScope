"""The engine adapter contract (app/scanning/engine_contract.py;
docs/plugin-contract.md, part 2): the adapters that ship keep it, a sample
adapter is added by registering it and by nothing else, and what the
contract leaves in core is held there whatever the adapter does.

Everything runs on this machine's loopback interface: the "target" is a
server this file starts, the "engine" the few lines of
tests/sample_adapter.py."""

from __future__ import annotations

import http.server
import re
import threading
from collections import namedtuple
from pathlib import Path

import pytest

from app.enums import Confidence, ScanEngine, Severity
from app.enums import TestClass as _TC  # not a test, whatever its name
from app.scanning import engine_contract, engines, runner
from app.scanning.engine_contract import ContractError
from app.scanning.engines import EngineResult
from app.scanning.normalize import RawFinding, normalize
from tests.sample_adapter import MARKER, SampleAdapter
from tests.test_review_engines import _ctx

APP = Path(__file__).resolve().parents[1] / "app"
# What the engine loop is handed in place of a test class of the plan: a
# stage by its name. A scan's plan cannot name it (app.enums.TestClass).
Stage = namedtuple("Stage", "value")
SAMPLE = Stage("sample")


class _Lab(http.server.BaseHTTPRequestHandler):
    def _answer(self) -> None:
        self.server.seen.append((self.command, self.path))
        body = MARKER if self.path == "/status" else b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_DELETE = _answer

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def lab():
    """Two servers on the loopback interface: the target, and one beside it
    that is not in the scan's scope."""
    servers = []
    for _ in range(2):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Lab)
        server.seen = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
    target, beside = servers
    yield namedtuple("Lab", "url port seen beside beside_seen")(
        f"http://127.0.0.1:{target.server_port}",
        target.server_port,
        target.seen,
        f"http://127.0.0.1:{beside.server_port}",
        beside.seen,
    )
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def sample():
    """The sample adapter, registered the way any adapter is, and taken out
    again."""
    adapter = SampleAdapter()
    engine_contract.register(adapter, name="sample")
    yield adapter
    engine_contract.unregister("sample")


def _run(lab, **kwargs) -> tuple[list, dict, dict]:
    results: dict = {}
    raw, report = runner._run_engines(
        [SAMPLE],
        lab.url,
        kwargs.pop("ctx", _ctx(lab.port)),
        halt_check=kwargs.pop("halt_check", lambda: False),
        results=results,
        **kwargs,
    )
    return raw, report["sample"], results


# ── the adapters that ship ───────────────────────────────────────────────────


def test_the_adapters_that_ship_keep_the_contract_and_are_registered_through_it() -> None:
    assert engine_contract.CONTRACT == 1
    assert engines.ENGINES is engine_contract.table()
    assert set(engine_contract.registered()) == {"nuclei", "zap"}
    for name, adapter in engine_contract.registered().items():
        assert engine_contract.problems(adapter) == [], name
        assert isinstance(adapter, engine_contract.Adapter)
        assert adapter.contract == engine_contract.CONTRACT
        # The name it runs as is the name its findings are stored under.
        assert adapter.engine is ScanEngine(name)
        assert engine_contract.stored_name(name) is adapter.engine
    # The table still answers by the stored name, as every caller asks it.
    assert isinstance(engines.ENGINES[ScanEngine.NUCLEI], engines.NucleiEngine)
    assert isinstance(engines.ENGINES[ScanEngine.ZAP], engines.ZapEngine)


# ── a sample adapter, added with no edit to core files ───────────────────────


def test_a_sample_adapter_runs_behind_the_scope_proxy_by_being_registered(lab, sample) -> None:
    progress: list[int] = []
    raw, entry, results = _run(
        lab,
        urls=[f"{lab.url}/admin"],
        rate_limit=7,
        request_timeout=3.0,
        user_agent="riftscope-test",
        auth_headers={"X-Session": "s"},
        excluded_paths=("/private",),
        severity_floor=Severity.LOW,
        spent=progress.append,
    )
    # Core handed it the two addresses and the plan's values, by the names
    # the contract lists, and nothing else.
    given = dict(sample.given)
    assert given.pop("base_url") == lab.url
    assert given.pop("proxy_url").startswith("http://127.0.0.1:")
    assert set(given) == set(engine_contract.RUN_KEYWORDS)
    assert (given["rate_limit"], given["request_timeout"], given["user_agent"]) == (
        7,
        3.0,
        "riftscope-test",
    )
    assert given["allow_unsafe_methods"] is False and given["severity_floor"] == Severity.LOW
    assert given["urls"] == [f"{lab.url}/admin"] and given["excluded_paths"] == ("/private",)
    assert callable(given["halt_check"]) and callable(given["on_progress"])

    # Its requests reached the target through the proxy, and were counted
    # against the run.
    assert lab.seen == [("GET", "/status"), ("GET", "/admin")]
    assert entry["available"] and "failed" not in entry, entry
    assert (entry["findings"], entry["requests"]) == (1, 2)
    assert progress == [2]

    # Its finding is in the shape every finding has, and core wrote the stage
    # on it. It is handed back and not stored: the database has no engine
    # named "sample" (the enum scan_engine), and no check is registered for a
    # stage of that name.
    assert raw == [] and entry["not_stored"] == 1
    (finding,) = results["sample"].findings
    assert isinstance(finding, RawFinding) and finding.test_class == "sample"
    normal = normalize(finding, "a-target")
    assert (normal.title, normal.cwe, normal.endpoint) == (
        "The sample marker is served",
        "CWE-200",
        "/status",
    )
    assert (normal.check_id, normal.check_version, normal.definitions_version) == ("", "", "")


def test_scope_safe_methods_the_budget_and_the_switch_stay_in_core(lab, sample) -> None:
    # An address beside the target: the proxy refuses it, and it is never asked.
    _raw, entry, _ = _run(lab, urls=[f"{lab.beside}/elsewhere"])
    assert lab.beside_seen == []
    assert entry["refused"] == 1 and lab.beside.rsplit(":", 1)[1] in entry["refused_example"]

    # A method that changes something, in a scan without the destructive
    # authorization: told so (allow_unsafe_methods is False), and held to it.
    sample.method = "POST"
    lab.seen.clear()
    _raw, entry, _ = _run(lab)
    assert lab.seen == [] and entry["refused"] == 1
    assert "GET, HEAD and OPTIONS only" in entry["refused_example"]
    # With both keys the same request passes: the authorization is the
    # scan's, and the proxy reads it from the scan, not from the adapter.
    _raw, entry, _ = _run(lab, ctx=_ctx(lab.port, destructive=True))
    assert lab.seen == [("POST", "/status")] and "refused" not in entry
    assert sample.given["allow_unsafe_methods"] is True
    sample.method = "GET"

    # The run's request budget: one request is left, three are tried.
    lab.seen.clear()
    spent: list[int] = []
    _raw, entry, _ = _run(
        lab, urls=[f"{lab.url}/a", f"{lab.url}/b"], budget_left=lambda: 1, spent=spent.append
    )
    assert lab.seen == [("GET", "/status")] and entry["over_budget"] == 2
    # Nothing left: the adapter is not started at all.
    lab.seen.clear()
    sample.given = {}
    _raw, entry, _ = _run(lab, budget_left=lambda: 0)
    assert entry["detail"].startswith("not run — the request budget was reached")
    assert sample.given == {} and lab.seen == []
    # …nor in a run core has reason not to go on with.
    _raw, entry, _ = _run(lab, not_run=lambda: "the target no longer answers")
    assert sample.given == {} and "the target no longer answers" in entry["detail"]

    # The kill switch, for an adapter that does not ask about it: the proxy
    # lets nothing through.
    sample.heeds_halt = False
    _raw, entry, _ = _run(lab, halt_check=lambda: True)
    assert sample.given != {} and lab.seen == []


# ── what an adapter hands back ───────────────────────────────────────────────


class _Hands:
    """An adapter that hands back whatever it was made with."""

    contract = engine_contract.CONTRACT
    engine = None

    def __init__(self, back) -> None:
        self.back = back

    def is_available(self) -> bool:
        return True

    def run(self, base_url: str, proxy_url: str, **plan):
        return self.back


def _finding(**over) -> RawFinding:
    fields = {
        "title": "t",
        "description": "d",
        "severity": Severity.LOW,
        "confidence": Confidence.MEDIUM,
        "cwe": "CWE-200",
        "owasp_category": "",
        "cvss_vector": "",
        "endpoint": "/",
    }
    return RawFinding(**{**fields, **over})


@pytest.mark.parametrize(
    ("back", "said"),
    [
        ({"findings": []}, "handed back dict, not an EngineResult"),
        (EngineResult(None, True, [{"title": "x"}]), "a finding that is not a RawFinding"),
        # A built-in check's name is not an adapter's to file under…
        (
            EngineResult(None, True, [_finding(check="security_headers.missing")]),
            "is not a registered check of the stage sample",
        ),
        (
            EngineResult(None, True, [_finding(check="nuclei.template")]),
            "is not a registered check of the stage sample",
        ),
        # …and neither is one nobody registered.
        (
            EngineResult(None, True, [_finding(check="sample.made_up")]),
            "is not a registered check of the stage sample",
        ),
    ],
)
def test_a_result_that_breaks_the_contract_fails_the_engine_and_files_nothing(
    lab, monkeypatch, back, said
) -> None:
    monkeypatch.setitem(engine_contract.table(), "sample", _Hands(back))
    raw, entry, results = _run(lab)
    assert raw == [] and entry["failed"] is True and entry["findings"] == 0
    assert "ContractError" in entry["detail"] and said in entry["detail"]
    assert results["sample"].findings == []


def test_core_writes_the_engines_name_and_the_delivered_mark_on_a_finding(monkeypatch) -> None:
    # Under a stored name: a finding that says it is another engine's, and
    # one that claims a delivered check, are filed as what they are.
    forged = _finding(
        check="nuclei.template",
        engine=ScanEngine.BASELINE,
        filed_under=("nuclei.pkg.forged", "9", "nuclei-templates@2031.01.01.1"),
    )
    plain = _finding(param="other")
    hands = _Hands(EngineResult(ScanEngine.NUCLEI, True, [forged, plain]))
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, hands)
    raw, report = runner._run_engines(
        [_TC.NUCLEI], "http://127.0.0.1:9", _ctx(), halt_check=lambda: False
    )
    assert "failed" not in report["nuclei"]
    assert [f.engine for f in raw] == [ScanEngine.NUCLEI, ScanEngine.NUCLEI]
    assert [f.test_class for f in raw] == ["nuclei", "nuclei"]
    assert raw[0].filed_under is None and raw[0].check == "nuclei.template"
    assert "not_stored" not in report["nuclei"]


# ── registration ─────────────────────────────────────────────────────────────


class _Short(SampleAdapter):
    def run(self, base_url: str, proxy_url: str, *, timeout=None):
        raise AssertionError("never called")


class _Needs(SampleAdapter):
    def run(self, base_url: str, proxy_url: str, database, **plan):
        raise AssertionError("never called")


def _with(**attributes) -> SampleAdapter:
    adapter = SampleAdapter()
    for key, value in attributes.items():
        setattr(adapter, key, value)
    return adapter


@pytest.mark.parametrize(
    ("adapter", "name", "said"),
    [
        (_with(contract=2), "sample", "written to contract 2; this is contract 1"),
        (_with(contract=None), "sample", "written to contract None"),
        (_with(engine="sample"), "sample", "not a stored engine name"),
        (_Short(), "sample", "does not take templates_dir, halt_check"),
        (_Needs(), "sample", "needs database, which core does not pass"),
        (object(), "sample", "it has no run()"),
        (SampleAdapter(), "Sample Engine", "is not a name for an adapter"),
        (SampleAdapter(), None, "is not a name for an adapter"),
        # An adapter is not replaced by registering another under its name…
        (SampleAdapter(), "nuclei", "an adapter named nuclei is registered already"),
        # …and a new one does not file under a stored name that is not its own.
        (_with(engine=ScanEngine.NUCLEI), "sample", "stored as nuclei"),
        (SampleAdapter(), "apk", "stored as nothing"),
    ],
)
def test_an_adapter_that_does_not_keep_the_contract_is_not_registered(adapter, name, said) -> None:
    before = engine_contract.registered()
    with pytest.raises(ContractError) as refused:
        engine_contract.register(adapter, name=name)
    assert said in str(refused.value), str(refused.value)
    assert engine_contract.registered() == before


def test_an_adapter_that_ships_is_not_unregistered(sample) -> None:
    assert set(engine_contract.registered()) == {"nuclei", "zap", "sample"}
    with pytest.raises(ContractError, match="ships with the build"):
        engine_contract.unregister("nuclei")
    engine_contract.unregister("sample")
    engine_contract.unregister("sample")  # gone already: nothing to do
    assert set(engine_contract.registered()) == {"nuclei", "zap"}
    engine_contract.register(sample, name="sample")  # (the fixture takes it out)


# ── no adapter arrives as data ───────────────────────────────────────────────

_LOADS_CODE = re.compile(
    r"importlib|import_module|__import__|entry_points|pkg_resources|runpy|pickle|marshal"
    r"|(?<![\w.])(?:exec|eval|compile)\("
)


def test_registration_is_by_code_that_ships_and_nothing_delivered_reaches_it() -> None:
    sources = {p.relative_to(APP).as_posix(): p.read_text("utf-8") for p in APP.rglob("*.py")}
    # One place registers adapters: the module that defines the two that ship.
    assert sorted(rel for rel, text in sources.items() if "engine_contract.register(" in text) == [
        "scanning/engines.py"
    ]
    # …and beside it only the engine loop names the contract's module at all.
    assert sorted(rel for rel, text in sources.items() if "engine_contract" in text) == [
        "scanning/engines.py",
        "scanning/runner.py",
    ]
    # What reads delivered packages does not touch the table of adapters…
    for rel, text in sources.items():
        if rel.startswith("offline/"):
            assert "engine_contract" not in text and "ENGINES" not in text, rel
    # …and neither the contract nor the reader of delivered checks has a way
    # to load code: no import by name, no entry point, nothing evaluated.
    for rel in (
        "scanning/engine_contract.py",
        "scanning/delivered_checks.py",
        "offline/checks_package.py",
    ):
        found = _LOADS_CODE.search(sources[rel])
        assert found is None, f"{rel}: {found.group(0) if found else ''}"
