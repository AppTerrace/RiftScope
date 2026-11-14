"""Destructive check scaffolding — STUBS ONLY.

Destructive checks actively modify or attack a target (injection, brute force,
file-upload abuse) rather than merely reading it. They run only behind the
two-key authorization enforced upstream:

  1. the project carries ``allow_destructive`` (itself RoE-gated), and
  2. the individual scan opted in with ``destructive=True``.

Even then, every request still passes the same egress policy — scope allowlist,
authorization window, private/metadata-IP rules — and the kill switch is checked
before each request. The only thing the authorization relaxes is the HTTP-method
guard (see ``transport.DESTRUCTIVE_METHODS``).

The functions below are deliberately empty. Shipping ready-to-run exploit payloads
in the platform would be wrong: each project authorizes a specific, written set
of techniques, so a deployment fills these in with exactly what its RoE permits —
no more. Until then a class is marked as a stub (``@stub``): a destructive scan
performs no destructive traffic for it and produces no findings, and both the
plan and the scan's timeline say that the class is not implemented in this
build rather than showing it as run.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

from app.enums import DestructiveClass
from app.scanning.normalize import RawFinding
from app.scanning.transport import ScopedHttpClient

Check = Callable[[ScopedHttpClient, str], Iterator[RawFinding]]

# The functions of this module that do nothing yet (see :func:`stub`).
_STUBS: set[Check] = set()


def stub(fn: Check) -> Check:
    """Marks a destructive class that this build does not implement. The plan
    and the scan's timeline say so instead of presenting it as run. A
    deployment that fills a class in removes the mark (or registers its own
    function in ``DESTRUCTIVE_CHECKS``) and the class is planned, counted and
    run like any other."""
    _STUBS.add(fn)
    return fn


@stub
def check_active_sql_injection(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Stub. Implement only the SQL-injection probing your RoE authorizes."""
    return
    yield  # pragma: no cover - marks this a generator with no stub output


@stub
def check_brute_force(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Stub. Implement only the credential testing your RoE authorizes."""
    return
    yield  # pragma: no cover


@stub
def check_command_injection(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Stub. Implement only the command-injection probing your RoE authorizes."""
    return
    yield  # pragma: no cover


@stub
def check_file_upload_abuse(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Stub. Implement only the upload testing your RoE authorizes."""
    return
    yield  # pragma: no cover


DESTRUCTIVE_CHECKS: dict[DestructiveClass, Check] = {
    DestructiveClass.ACTIVE_SQL_INJECTION: check_active_sql_injection,
    DestructiveClass.BRUTE_FORCE: check_brute_force,
    DestructiveClass.COMMAND_INJECTION: check_command_injection,
    DestructiveClass.FILE_UPLOAD_ABUSE: check_file_upload_abuse,
}

# What a stage or a plan says of a class that is still a stub.
NOT_IMPLEMENTED = "not implemented in this build — nothing was sent"


def is_implemented(test_class: DestructiveClass) -> bool:
    """Whether this build has a check for ``test_class`` that does anything:
    one is registered, and it is not marked as a stub."""
    fn = DESTRUCTIVE_CHECKS.get(test_class)
    return fn is not None and fn not in _STUBS


def run_destructive_check(
    test_class: DestructiveClass, client: ScopedHttpClient, base_url: str
) -> Iterator[RawFinding]:
    """Run one destructive class, yielding each finding as it is produced — so
    a run that is halted or out of budget part-way through keeps what the
    class had already found."""
    fn = DESTRUCTIVE_CHECKS.get(test_class)
    if fn is None:
        return
    for rf in fn(client, base_url):
        rf.test_class = test_class.value
        yield rf
