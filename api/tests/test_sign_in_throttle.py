"""Failed sign-ins are limited for each client address, not only for each
account (ASVS 5.0.0 V2.4.1, V6.3.1; roadmap package P1-10)."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import sign_in_throttle
from app.config import Settings, get_settings
from app.models import AuditLog
from app.sign_in_throttle import FailureWindow, client_key
from tests.conftest import PASSWORD

_WRONG = "not-the-one-it-is"


@pytest.fixture
def limit(monkeypatch):
    def _set(failures: int, minutes: int = 15) -> None:
        monkeypatch.setattr(get_settings(), "sign_in_client_failures", failures)
        monkeypatch.setattr(get_settings(), "sign_in_client_window_minutes", minutes)

    return _set


@pytest.fixture
def auth_log():
    """What the sign-in routes wrote to the server's log. Read from the
    logger itself, and switched back on for the test: the migrations the
    tests begin with configure logging from alembic.ini, which switches off
    every logger that existed by then. (The API's container runs them in a
    process of their own.)"""
    lines: list[str] = []

    class Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(record.getMessage())

    handler = Keep(level=logging.WARNING)
    logger = logging.getLogger("riftscope.auth")
    was_off, logger.disabled = logger.disabled, False
    logger.addHandler(handler)
    yield lines
    logger.removeHandler(handler)
    logger.disabled = was_off


def _try(client: TestClient, email: str, typed: str = "", ip: str = ""):
    headers = {"X-Real-IP": ip} if ip else {}
    return client.post(
        "/api/auth/login", json={"email": email, "password": typed or _WRONG}, headers=headers
    )


def test_one_client_guessing_at_many_accounts_is_held(
    client: TestClient, make_user, limit, db: Session
) -> None:
    """One wrong password at each of many accounts locks none of them, and the
    lock on an account never sees it. The client's own count does."""
    limit(5)
    users = [make_user(email=f"person{i}@example.test") for i in range(4)]
    for user in users:
        assert _try(client, user.email, ip="203.0.113.7").status_code == 401
    # An address no account has counts the same.
    assert _try(client, "ghost@example.test", ip="203.0.113.7").status_code == 401

    held = _try(client, users[0].email, ip="203.0.113.7")
    assert held.status_code == 429
    assert "Too many failed sign-ins from this network" in held.json()["detail"]
    assert 1 <= int(held.headers["retry-after"]) <= 15 * 60
    # The right password is refused too, and is not even looked at.
    assert _try(client, users[1].email, PASSWORD, ip="203.0.113.7").status_code == 429
    assert "rs_session" not in client.cookies

    # No account was locked by it, and another client signs in.
    for user in users:
        db.refresh(user)
        assert user.locked_until is None and user.failed_logins == 1
    assert _try(client, users[1].email, PASSWORD, ip="203.0.113.8").status_code == 200


def test_the_answer_of_a_held_client_says_nothing_of_the_account(
    client: TestClient, make_user, limit
) -> None:
    limit(2)
    user = make_user()
    _try(client, user.email, ip="203.0.113.9")
    _try(client, user.email, ip="203.0.113.9")
    known = _try(client, user.email, ip="203.0.113.9")
    unknown = _try(client, "ghost@example.test", ip="203.0.113.9")
    assert known.status_code == unknown.status_code == 429
    assert known.json() == unknown.json()


def test_being_held_is_recorded_once_and_refused_attempts_are_not_counted(
    client: TestClient, make_user, limit, db: Session, auth_log
) -> None:
    limit(3)
    user = make_user()
    for _ in range(3):
        _try(client, "ghost@example.test", ip="203.0.113.10")
    for _ in range(5):
        assert _try(client, user.email, ip="203.0.113.10").status_code == 429

    # One entry in the audit log for the hold, and none for an address nobody
    # has: anyone could fill the log with those.
    rows = db.scalars(select(AuditLog)).all()
    assert [r.action for r in rows] == ["auth.client_throttled"]
    assert rows[0].ip == "203.0.113.10" and rows[0].entity_type == "client"
    assert rows[0].details == {"failures": 3, "window_minutes": 15}
    # The three failures are in the server's log, by client, and what was
    # typed is not.
    assert auth_log == ["sign-in refused: no account has that address, client 203.0.113.10"] * 3
    db.refresh(user)
    assert user.failed_logins == 0


def test_a_failed_sign_in_at_a_locked_account_goes_to_the_servers_log(
    client: TestClient, make_user, db: Session, auth_log
) -> None:
    user = make_user()
    for _ in range(10):
        _try(client, user.email)
    db.refresh(user)
    assert user.locked_until is not None
    auth_log.clear()
    assert _try(client, user.email, PASSWORD, ip="203.0.113.12").status_code == 401
    assert auth_log == ["sign-in refused: the account is locked or disabled, client 203.0.113.12"]


def test_a_wrong_code_at_the_second_step_counts_for_the_client(
    client: TestClient, make_user, limit, db: Session
) -> None:
    from app import second_factor, totp

    limit(2)
    user = make_user()
    secret = totp.new_secret()
    user.totp_secret_enc = second_factor.encrypt_secret(secret)
    user.totp_enabled_at = datetime.now(UTC)
    db.commit()
    first = _try(client, user.email, PASSWORD, ip="203.0.113.11")
    assert first.status_code == 202
    for _ in range(2):
        wrong = client.post(
            "/api/auth/login/second-factor",
            json={"code": "000000"},
            headers={"X-Real-IP": "203.0.113.11"},
        )
        assert wrong.status_code == 401
    held = client.post(
        "/api/auth/login/second-factor",
        json={"code": "000000"},
        headers={"X-Real-IP": "203.0.113.11"},
    )
    assert held.status_code == 429
    assert "from this network" in held.json()["detail"]


def test_zero_switches_the_limit_off(client: TestClient, limit, db: Session) -> None:
    limit(0)
    for _ in range(40):
        assert _try(client, "ghost@example.test").status_code == 401
    assert db.scalars(select(AuditLog)).all() == []


def test_the_window_slides_and_memory_is_bounded() -> None:
    window = FailureWindow()
    assert window.wait_seconds("a", 2, 60.0, now=0.0) == 0
    assert window.add("a", 2, 60.0, now=0.0) is False
    assert window.add("a", 2, 60.0, now=10.0) is True
    assert window.wait_seconds("a", 2, 60.0, now=11.0) == 49
    assert window.wait_seconds("b", 2, 60.0, now=11.0) == 0
    # The first failure leaves the window: one try is free again.
    assert window.wait_seconds("a", 2, 60.0, now=60.0) == 0
    assert window.add("a", 2, 60.0, now=60.0) is True
    assert window.wait_seconds("a", 2, 60.0, now=71.0) == 0

    for i in range(sign_in_throttle._PRUNE_ABOVE + 50):
        window.add(f"k{i}", 2, 60.0, now=100.0)
    window.add("late", 2, 60.0, now=1000.0)
    assert list(window._seen) == ["late"]


def test_an_ipv6_client_is_its_64_and_an_ipv4_client_its_address() -> None:
    assert client_key("203.0.113.7") == "203.0.113.7"
    assert client_key("2001:db8:1:2:aaaa::1") == client_key("2001:db8:1:2:bbbb::9")
    assert client_key("2001:db8:1:2::1") != client_key("2001:db8:1:3::1")
    assert client_key("::ffff:203.0.113.7") == "203.0.113.7"
    assert client_key("") == "unknown"


def test_the_guide_gives_the_limits_the_code_has_and_every_way_in() -> None:
    """ASVS V6.1.1 and V6.1.3 ask for the limits and every way in to be
    written down. What is written is held to the code's own defaults."""
    root = Path(__file__).resolve().parents[2]
    guide = re.sub(r"\s+", " ", (root / "deploy" / "README.md").read_text(encoding="utf-8"))
    fields = Settings.model_fields
    for said in (
        f"after `RS_MAX_FAILED_LOGINS` wrong passwords or codes (default "
        f"`{fields['max_failed_logins'].default}`)",
        f"locked for `RS_LOCKOUT_MINUTES` (default `{fields['lockout_minutes'].default}`)",
        f"after `RS_SIGN_IN_CLIENT_FAILURES` failed sign-ins from one address (default "
        f"`{fields['sign_in_client_failures'].default}`)",
        f"within `RS_SIGN_IN_CLIENT_WINDOW_MINUTES` (default "
        f"`{fields['sign_in_client_window_minutes'].default}`)",
        "`RS_SIGN_IN_CLIENT_FAILURES=0` there, which switches this limit off",
        "**Someone locking a colleague out on purpose.**",
    ):
        assert said in guide, said
    ways = guide[guide.index("**The ways in.**") :]
    for way in (
        "| Password (`POST /api/auth/login`) |",
        "| Second step (`POST /api/auth/login/second-factor`) |",
        "| OpenID Connect, SAML |",
        "| Personal API token (`Authorization: Bearer rs_…`) |",
        "| Agent endpoint (`/api/mcp`) |",
        "| Scan worker, callback listener |",
        "| The server's shell (",
    ):
        assert way in ways, way
    # The stack hands both settings to the API.
    for name in ("compose.yaml", "deploy/docker-compose.coolify.yml"):
        compose = (root / name).read_text(encoding="utf-8")
        assert "RS_SIGN_IN_CLIENT_FAILURES:" in compose, name
        assert "RS_SIGN_IN_CLIENT_WINDOW_MINUTES:" in compose, name


def test_the_address_counted_is_the_one_the_web_server_saw(
    client: TestClient, make_user, limit
) -> None:
    """The address is read from X-Real-IP, which the shipped web server writes
    over whatever the client sent; X-Forwarded-For, whose first entry the
    client writes, changes nothing. That holds while every request passes
    the web server: no shipped stack publishes the API's own port, and no
    location that hands requests to the API sets a proxy header of its own
    (nginx would then drop the inherited ones, X-Real-IP with them)."""
    import yaml

    limit(3)
    user = make_user()
    for n in range(4):
        r = client.post(
            "/api/auth/login",
            json={"email": user.email, "password": _WRONG},
            headers={"X-Real-IP": "203.0.113.14", "X-Forwarded-For": f"198.51.100.{n}"},
        )
        assert r.status_code == (401 if n < 3 else 429)

    root = Path(__file__).resolve().parents[2]
    stacks = sorted(root.glob("compose*.yaml")) + sorted(
        (root / "deploy").glob("docker-compose*.yml")
    )
    assert len(stacks) >= 4
    for stack in stacks:
        services = yaml.safe_load(stack.read_text(encoding="utf-8"))["services"]
        assert "ports" not in (services.get("api") or {}), stack.name
    for name in ("web/nginx.conf", "deploy/nginx.conf"):
        server = (root / name).read_text(encoding="utf-8").split("server {", 1)[1]
        assert "\n    proxy_set_header X-Real-IP $remote_addr;\n" in server, name
        blocks = re.findall(r"\n    location [^{]*\{(.*?)\n    \}", server, re.S)
        proxied = [b for b in blocks if "proxy_pass http://api:8000" in b]
        assert proxied, name
        for block in proxied:
            assert "proxy_set_header" not in block, name
    guide = re.sub(r"\s+", " ", (root / "deploy" / "README.md").read_text(encoding="utf-8"))
    assert "No shipped compose file publishes the API's own port" in guide
