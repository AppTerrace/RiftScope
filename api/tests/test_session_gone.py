"""A scan does not go on as nobody and call itself completed.

A credential pasted for a target (a header, a cookie, a key) could stop
working mid-scan with nothing noticing: the scan went on asking, as a
visitor, and ended "completed". Now a token that says it has expired is
taken at its word; the logged-in check is asked again as the run goes; and a
session that is gone and cannot be made again ends the asking, with what was
found kept (app/scanning/transport.py, ``_session_guard``).
"""

from __future__ import annotations

import base64
import json
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from app.enums import ScanIntensity, ScanProfile, TargetAuthKind, TargetType
from app.scanning import transport
from app.scanning.auth import AuthError, AuthSession, build_auth_spec, token_expiry
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import RequestBudgetExhausted, ScopedHttpClient, SessionGone

BASE = "https://app.test"
CHECK = f"{BASE}/api/me"


def _token(exp: float | None) -> str:
    def part(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    claims = {"sub": "mira"} | ({"exp": int(exp)} if exp is not None else {})
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.c2lnbmF0dXJl"


def _ctx() -> EgressContext:
    now = datetime.now(UTC)
    return EgressContext(
        allowed_hosts=frozenset({"app.test"}),
        allowed_ports=frozenset({443}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
    )


def _client(session: AuthSession, sender) -> ScopedHttpClient:
    return ScopedHttpClient(
        _ctx(),
        rate_limiter=RateLimiter(10_000),
        resolver=lambda host: ["93.184.216.34"],
        sender=sender,
        auth=session,
    )


def _header(token: str, **config) -> AuthSession:
    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER, config=config, secret={"header_value": f"Bearer {token}"}
    )
    return AuthSession(spec, BASE)


# ── what a token says of itself ──────────────────────────────────────────────


def test_a_tokens_expiry_is_read_and_anything_else_says_nothing() -> None:
    soon = time.time() + 600
    assert token_expiry([f"Bearer {_token(soon)}"]) == int(soon)
    assert token_expiry([_token(soon), _token(soon + 60)]) == int(soon)
    assert token_expiry([_token(None)]) is None
    assert token_expiry(["sid=abc12345", "a.b.c", "", "not.a.token"]) is None
    # Three parts that are not a token's: no claim is believed.
    assert token_expiry(["eyJ4IjoxfQ.eyJleHAiOjF9.x"]) is None


def test_a_token_that_has_expired_fails_the_login_before_anything_is_tested() -> None:
    sent: list[str] = []

    def sender(method, url, timeout, headers, body):
        sent.append(url)
        return 200, {}, "mira"

    client = _client(_header(_token(time.time() - 3600), logged_in_url=CHECK), sender)
    with pytest.raises(AuthError, match="says it expired on"):
        client.prepare()
    assert sent == []


def test_a_token_that_expires_while_the_scan_runs_ends_the_asking(monkeypatch) -> None:
    def sender(method, url, timeout, headers, body):
        return 200, {}, "public page"

    session = _header(_token(time.time() + 60))
    client = _client(session, sender)
    client.prepare()
    assert client.get(f"{BASE}/a").status == 200
    # A minute later the token has ended, by its own word. The target still
    # answers 200 to everybody: nothing else would have shown it.
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 120)
    with pytest.raises(SessionGone) as gone:
        client.get(f"{BASE}/b")
    assert "token expired at" in gone.value.reached
    assert gone.value.final and isinstance(gone.value, RequestBudgetExhausted)
    assert client.session_state == "lost" and client.session_was_lost
    # And it stays ended: nothing is asked as nobody afterwards.
    with pytest.raises(SessionGone):
        client.get(f"{BASE}/c")


# ── a pasted credential the target stops taking ──────────────────────────────


def test_pasted_credentials_that_are_refused_end_the_asking() -> None:
    """With a logged-in check: a 401 asks the check, the check fails, and a
    credential that was pasted cannot be made again."""
    state = {"alive": True}

    def sender(method, url, timeout, headers, body):
        if not state["alive"]:
            return 401, {}, "no"
        return 200, {}, "mira"

    client = _client(_header("opaque-token-1", logged_in_url=CHECK), sender)
    client.prepare()
    assert client.get(f"{BASE}/orders").status == 200
    state["alive"] = False
    assert client.get(f"{BASE}/orders").status == 401  # the answer that showed it
    with pytest.raises(SessionGone) as gone:
        client.get(f"{BASE}/next")
    assert "could not be established again" in gone.value.reached


def test_the_check_is_asked_again_as_the_run_goes(monkeypatch) -> None:
    """A target that answers a dead session with what it shows anybody: only
    the logged-in check tells, so it is asked again every so many requests."""
    monkeypatch.setattr(transport, "SESSION_CHECK_EVERY", 5)
    state = {"alive": True}
    asked: list[str] = []

    def sender(method, url, timeout, headers, body):
        asked.append(url)
        if url == CHECK:
            return (200, {}, "mira") if state["alive"] else (200, {}, "please sign in")
        return 200, {}, "a page for everybody"

    session = _header("opaque-token-2", logged_in_url=CHECK, logged_in_contains="mira")
    client = _client(session, sender)
    client.prepare()
    for n in range(12):
        client.get(f"{BASE}/p{n}")
    assert asked.count(CHECK) >= 3 and client.session_state == "verified"
    state["alive"] = False
    with pytest.raises(SessionGone) as gone:
        for n in range(12):
            client.get(f"{BASE}/q{n}")
    assert "logged-in check no longer passes" in gone.value.reached


def test_a_form_login_is_made_again_when_the_check_fails(monkeypatch) -> None:
    monkeypatch.setattr(transport, "SESSION_CHECK_EVERY", 4)
    state = {"session": 1, "dropped": False}

    def sender(method, url, timeout, headers, body):
        cookie = (headers or {}).get("Cookie", "")
        if url.endswith("/login") and method == "POST":
            state["session"] += 1
            state["dropped"] = False
            return 200, {"set-cookie": f"sid=s{state['session']}; Path=/"}, "welcome"
        if url == CHECK:
            ok = cookie == f"sid=s{state['session']}" and not state["dropped"]
            return (200, {}, "mira") if ok else (200, {}, "please sign in")
        return 200, {}, "a page for everybody"

    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={
            "login_url": f"{BASE}/login",
            "username": "mira",
            "prefetch_login": False,
            "logged_in_url": CHECK,
            "logged_in_contains": "mira",
        },
        secret={"password": "pw-123456"},
    )
    client = _client(AuthSession(spec, BASE), sender)
    client.prepare()
    state["dropped"] = True  # the target forgets the session, and says nothing
    for n in range(10):
        client.get(f"{BASE}/p{n}")
    assert client.session_state == "verified" and client.relogins == 1
    assert "established again" in client.session_note


def test_without_a_check_and_without_an_expiry_nothing_is_asked_extra() -> None:
    asked: list[str] = []

    def sender(method, url, timeout, headers, body):
        asked.append(url)
        return 200, {}, "ok"

    client = _client(_header("opaque-token-3"), sender)
    client.prepare()
    for n in range(600):
        client.get(f"{BASE}/p{n}")
    assert len(asked) == 600 and client.session_state == "unverified"


# ── the plan says so before anyone approves it ───────────────────────────────


def _target(kind, config) -> SimpleNamespace:
    return SimpleNamespace(
        id="t",
        type=TargetType.WEB_APP,
        base_url=f"{BASE}/",
        hostname="app.test",
        auth_kind=kind,
        auth_config=config,
    )


def test_a_plan_warns_of_pasted_credentials_with_no_check() -> None:
    def notes(kind, config) -> str:
        return " ".join(
            build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, _target(kind, config), []).notes
        )

    assert "NO LOGGED-IN CHECK" in notes(TargetAuthKind.HEADER, {})
    assert "NO LOGGED-IN CHECK" in notes(TargetAuthKind.COOKIE, {"logged_in_url": " "})
    assert "NO LOGGED-IN CHECK" not in notes(TargetAuthKind.HEADER, {"logged_in_url": CHECK})
    assert "NO LOGGED-IN CHECK" not in notes(TargetAuthKind.NONE, {})
    # A login that signs in is weighed by its own answer.
    assert "NO LOGGED-IN CHECK" not in notes(
        TargetAuthKind.FORM, {"login_url": f"{BASE}/login", "username": "mira"}
    )
