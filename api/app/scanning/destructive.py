"""Destructive check scaffolding — STUBS ONLY.

Destructive checks actively modify or attack a target (injection, brute force,
file-upload abuse) rather than merely reading it. They run only behind the
two-key authorization enforced upstream:

  1. the engagement carries ``allow_destructive`` (itself RoE-gated), and
  2. the individual scan opted in with ``destructive=True``.

Even then, every request still passes the same egress policy — scope allowlist,
authorization window, private/metadata-IP rules — and the kill switch is checked
before each request. The only thing the authorization relaxes is the HTTP-method
guard (see ``transport.DESTRUCTIVE_METHODS``).

The functions below are deliberately empty. Shipping ready-to-run exploit payloads
in the platform would be wrong: each engagement authorizes a specific, written set
of techniques, so a deployment fills these in with exactly what its RoE permits —
no more. Until then a destructive scan runs the stubs, performs no destructive
traffic, and produces no findings.
"""

from __future__ import annotations

from collections.abc import Iterator

from app.enums import DestructiveClass
from app.scanning.normalize import RawFinding
from app.scanning.transport import ScopedHttpClient


def check_active_sql_injection(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Stub. Implement only the SQL-injection probing your RoE authorizes."""
    return
    yield  # pragma: no cover - marks this a generator with no stub output


def check_brute_force(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Stub. Implement only the credential testing your RoE authorizes."""
    return
    yield  # pragma: no cover


def check_command_injection(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Stub. Implement only the command-injection probing your RoE authorizes."""
    return
    yield  # pragma: no cover


def check_file_upload_abuse(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Stub. Implement only the upload testing your RoE authorizes."""
    return
    yield  # pragma: no cover


DESTRUCTIVE_CHECKS = {
    DestructiveClass.ACTIVE_SQL_INJECTION: check_active_sql_injection,
    DestructiveClass.BRUTE_FORCE: check_brute_force,
    DestructiveClass.COMMAND_INJECTION: check_command_injection,
    DestructiveClass.FILE_UPLOAD_ABUSE: check_file_upload_abuse,
}


def run_destructive_check(
    test_class: DestructiveClass, client: ScopedHttpClient, base_url: str
) -> list[RawFinding]:
    fn = DESTRUCTIVE_CHECKS.get(test_class)
    if fn is None:
        return []
    out = list(fn(client, base_url))
    for rf in out:
        rf.test_class = test_class.value
    return out
