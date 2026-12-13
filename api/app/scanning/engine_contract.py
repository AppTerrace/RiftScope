"""The contract an engine adapter implements, and where one is registered.

An **engine** is a scanner RiftScope did not write (Nuclei, ZAP), run for one
scan behind an **adapter** (app/scanning/engines.py; docs/adr/0040-external-engines.md).
This module writes down what an adapter is, holds an adapter and what it
hands back to that, and keeps the one table of adapters. The contract in
prose, with its version and how it changes, is docs/plugin-contract.md,
part 2.

What an adapter is given, and nothing else (:data:`RUN_KEYWORDS`):

    base_url     the target's address, which the gate opened for this scan
    proxy_url    the scope proxy started for this run: the adapter's only
                 way to the target
    the plan's values: a time limit, a request rate, a request timeout, the
    severity floor, the paths to leave alone, the headers of the scan's
    session, further addresses of the same target, whether the scan carries
    the destructive authorization, a way to ask whether the run was halted,
    and a way to report progress

It is not given the database, the scan, the project, the scope context, the
client the built-in checks send through, or the gate. What stays in core,
whatever an adapter does (app/scanning/runner.py, ``_run_engines``):

- **The authorization gate** is asked before a scan starts and while it
  runs; an adapter is started only inside a run the gate opened.
- **Scope**: the proxy the adapter is handed asks the scan's own policy for
  every request (host, port, time window, excluded paths) and refuses what
  is outside it.
- **The safe-mode rules**: without both keys of the destructive
  authorization the proxy lets GET, HEAD and OPTIONS through and nothing
  else; ``allow_unsafe_methods`` tells the adapter so, it does not grant it.
- **Rate and budget**: the proxy holds the run to the plan's rate and to
  what is left of its request budget, and core counts what was sent.
- **The kill switch and the time limit**: the proxy stops answering when the
  run is halted, and core does not start an adapter in a run that is over.
- **What is filed**: core writes the stage and the engine's name on every
  finding (an adapter cannot file as another), takes a finding only under a
  check registered for the adapter's own stage, and stores nothing for an
  adapter whose name findings cannot be stored under.

What the contract cannot hold by itself: an adapter is code in this process,
and code can open a socket of its own. So an adapter is **code that ships
with the build**, registered by an explicit call to :func:`register`: nothing
here reads an entry point, a setting, a file or a delivered package, and no
package can add one. An adapter that starts a program wraps its command with
``engine_hold.command``, which puts the program in a network of its own where
the host allows it (docs/adr/0009-engine-hold.md).

The name an adapter's findings are stored under is a value of
``app.enums.ScanEngine``, which the database holds as the enum
``scan_engine``. An adapter registered under another name (a sample, in a
test) runs behind the same proxy and limits, and its findings are handed back
to whoever asked for the results but never stored: a new stored name is a
schema migration, which this module does not make.
"""

from __future__ import annotations

import inspect
import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from app.enums import ScanEngine, Severity

if TYPE_CHECKING:  # pragma: no cover
    from app.scanning.engines import EngineResult

# The version of this contract. An adapter says which it was written to
# (``contract``); one written to another is not registered.
CONTRACT = 1

# What ``run`` is called with by keyword, beside the two addresses. An adapter
# takes every one of them (by name, or as ``**kwargs``) and needs no other.
RUN_KEYWORDS = (
    "templates_dir",
    "timeout",
    "halt_check",
    "on_progress",
    "auth_headers",
    "rate_limit",
    "urls",
    "excluded_paths",
    "user_agent",
    "allow_unsafe_methods",
    "request_timeout",
    "severity_floor",
)

_NAME = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
_STORED = frozenset(e.value for e in ScanEngine)


class ContractError(Exception):
    """An adapter, or what it handed back, does not keep the contract."""


@runtime_checkable
class Adapter(Protocol):
    """What core calls. ``engine`` is the name the adapter's findings are
    stored under (None: none can be), ``contract`` the version of the
    contract it was written to."""

    @property
    def engine(self) -> ScanEngine | None: ...

    @property
    def contract(self) -> int: ...

    def is_available(self) -> bool:
        """Whether the engine can run on this host. Sends nothing."""

    def run(
        self,
        base_url: str,
        proxy_url: str,
        *,
        templates_dir: str | None = None,
        timeout: int | None = None,
        halt_check: Callable[[], bool] | None = None,
        on_progress: Callable[[dict], None] | None = None,
        auth_headers: dict[str, str] | None = None,
        rate_limit: int | None = None,
        urls: list[str] | None = None,
        excluded_paths: tuple[str, ...] = (),
        user_agent: str | None = None,
        allow_unsafe_methods: bool = False,
        request_timeout: float | None = None,
        severity_floor: Severity | None = None,
    ) -> EngineResult:
        """Run the engine once against ``base_url``, every request through
        ``proxy_url``, and hand back what it found (an ``EngineResult`` whose
        findings are ``RawFinding``). The keywords are :data:`RUN_KEYWORDS`."""


def problems(adapter: object) -> list[str]:
    """Why ``adapter`` is not one core can call; empty when it is."""
    found: list[str] = []
    written_to = getattr(adapter, "contract", None)
    if written_to != CONTRACT or isinstance(written_to, bool):
        found.append(f"it was written to contract {written_to!r}; this is contract {CONTRACT}")
    stored = getattr(adapter, "engine", "")
    if stored is not None and not isinstance(stored, ScanEngine):
        found.append("its engine is not a stored engine name (app.enums.ScanEngine) or None")
    available = getattr(adapter, "is_available", None)
    if not callable(available):
        found.append("it has no is_available()")
    run = getattr(adapter, "run", None)
    if not callable(run):
        found.append("it has no run()")
        return found
    try:
        parameters = list(inspect.signature(run).parameters.values())
    except (TypeError, ValueError):
        found.append("the parameters of its run() cannot be read")
        return found
    positional = [p for p in parameters if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
    if len(positional) < 2 and not any(p.kind == p.VAR_POSITIONAL for p in parameters):
        found.append("its run() does not take the target's address and the proxy's")
    takes_any = any(p.kind == p.VAR_KEYWORD for p in parameters)
    named = {p.name for p in parameters if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)}
    missing = [k for k in RUN_KEYWORDS if k not in named and not takes_any]
    if missing:
        found.append(f"its run() does not take {', '.join(missing)}")
    needs = [
        p.name
        for p in parameters[2:]
        if p.default is p.empty
        and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)
        and p.name not in RUN_KEYWORDS
    ]
    if needs:
        found.append(f"its run() needs {', '.join(needs)}, which core does not pass")
    return found


# The one table of adapters, by name: app.scanning.engines.ENGINES is this
# dictionary. A stored name is a ``ScanEngine`` value, which is a str.
_TABLE: dict[str, Any] = {}


def table() -> dict[str, Any]:
    """The table itself (app/scanning/engines.py names it ``ENGINES``)."""
    return _TABLE


def stored_name(name: str) -> ScanEngine | None:
    """The engine name findings of the adapter registered as ``name`` are
    stored under, or None where the database has no such name."""
    return ScanEngine(name) if name in _STORED else None


def register(adapter: Adapter, *, name: str | None = None) -> None:
    """Add an adapter to the table, by an explicit call from code that ships
    with the build (app/scanning/engines.py does it for Nuclei and ZAP).

    ``name`` is the stage it runs as; by default the name its findings are
    stored under. Refused (ContractError): an adapter that does not keep the
    contract, a name that is taken (an adapter is not replaced by
    registering another), and an adapter that would file under a stored name
    that is not its own."""
    found = problems(adapter)
    stored = adapter.engine if not found else None
    key = name if name is not None else (stored.value if stored is not None else "")
    if not found and not _NAME.match(key):
        found.append(f"{key!r} is not a name for an adapter (lower case, 2 to 32 characters)")
    if not found and key in _TABLE:
        found.append(f"an adapter named {key} is registered already")
    if not found and (stored.value if stored is not None else None) != (
        key if key in _STORED else None
    ):
        found.append(
            f"it is registered as {key} and says its findings are stored as "
            f"{stored.value if stored is not None else 'nothing'}"
        )
    if found:
        raise ContractError(f"{type(adapter).__name__} is not registered: {'; '.join(found)}")
    _TABLE[key] = adapter


def unregister(name: str) -> None:
    """Take an adapter out of the table again. Not one whose name findings
    are stored under: those ship with the build."""
    if name in _STORED:
        raise ContractError(f"{name} ships with the build and is not unregistered")
    _TABLE.pop(name, None)


def registered() -> dict[str, Any]:
    """Every adapter in the table, by name (a copy)."""
    return {str(name): adapter for name, adapter in _TABLE.items()}


def accepted(name: str, result: object) -> EngineResult:
    """Hold what the adapter run as ``name`` handed back to the contract
    before any of it is used, and write on its findings what is core's to
    say. Raises ContractError; core then reports the engine as failed and
    takes none of its findings.

    - The result is an ``EngineResult`` and each finding a ``RawFinding``.
    - Each finding names no check, or a check the shipped registry holds for
      this adapter's own stage: an adapter does not file under a built-in
      check's name, or under one nobody registered.
    - The engine's name on each finding is written here, not read: the name
      the adapter runs as, where findings can be stored under it. So is the
      mark of a delivered check, which an adapter cannot set."""
    from app.scanning import check_registry
    from app.scanning.engines import EngineResult
    from app.scanning.normalize import RawFinding

    if not isinstance(result, EngineResult):
        raise ContractError(f"{name} handed back {type(result).__name__}, not an EngineResult")
    if not isinstance(result.findings, list):
        raise ContractError(f"the findings {name} handed back are not a list")
    stored = stored_name(name)
    for finding in result.findings:
        if not isinstance(finding, RawFinding):
            raise ContractError(f"{name} handed back a finding that is not a RawFinding")
        if finding.check:
            check = check_registry.get(finding.check)
            if check is None or check.test_class != name:
                raise ContractError(
                    f"{name} filed a finding under {finding.check!r}, which is not a "
                    f"registered check of the stage {name}"
                )
        # Which delivered check a result is filed under is core's to say
        # (app/scanning/delivered_checks.py), after this.
        finding.filed_under = None
        if stored is not None:
            finding.engine = stored
    return result
