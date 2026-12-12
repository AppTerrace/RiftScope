"""A password someone else made for an account expires when it is not used in
time, and is changed at its first use (ASVS 5.0.0 V6.4.1; roadmap package
P1-10). The change at first use is held by tests/test_password_change_required.py."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app import seed, temporary_passwords
from app.config import Settings, get_settings
from app.models import AuditLog, User
from app.rbac import Role
from tests.conftest import PASSWORD

NEW = "a-phrase-of-my-own-42"


def _sign_in(client, email: str, password: str):
    return client.post("/api/auth/login", json={"email": email, "password": password})


def _age(db, user: User, hours: float) -> None:
    """The account as it would be had it been made this long ago."""
    user.created_at = datetime.now(UTC) - timedelta(hours=hours)
    db.commit()


def test_a_first_password_that_was_not_used_in_time_is_refused(client, make_user, db) -> None:
    assert temporary_passwords.valid_hours() == 72
    user = make_user(must_change_password=True)
    _age(db, user, 71)
    assert _sign_in(client, user.email, PASSWORD).status_code == 200
    client.post("/api/auth/logout")

    _age(db, user, 73)
    late = _sign_in(client, user.email, PASSWORD)
    assert late.status_code == 401
    assert late.json()["detail"] == temporary_passwords.EXPIRED
    assert not client.cookies and client.get("/api/auth/me").status_code == 401
    # Written down, with the reason and not the password.
    last = db.scalars(select(AuditLog).order_by(AuditLog.id.desc())).first()
    assert last is not None and last.action == "auth.login_failed"
    assert last.entity_id == str(user.id)
    assert last.details == {"during": "login", "reason": "temporary_password_expired"}
    # A wrong password at that account is told nothing of it.
    wrong = _sign_in(client, user.email, "not-the-one-it-is")
    assert wrong.status_code == 401 and wrong.json()["detail"] == "Invalid email or password"


def test_a_password_its_owner_chose_does_not_expire(client, make_user, db) -> None:
    user = make_user()
    _age(db, user, 24 * 400)
    assert temporary_passwords.expired(db, user) is False
    assert _sign_in(client, user.email, PASSWORD).status_code == 200


def test_the_time_counts_from_when_the_password_was_made_for_the_account(
    client, make_user, login, db
) -> None:
    """Read from the audit log: the account being made with a password, and
    each reset after it."""
    admin = login(make_user(Role.ADMIN))
    made = admin.post(
        "/api/users",
        json={"email": "new@example.test", "name": "New", "role": "Tester", "password": PASSWORD},
    )
    assert made.status_code == 201, made.text
    user = db.scalar(select(User).where(User.email == "new@example.test"))
    created = db.scalars(select(AuditLog).where(AuditLog.action == "user.create")).one()
    assert temporary_passwords.made_at(db, user) == created.created_at
    at = created.created_at
    assert temporary_passwords.expired(db, user, at + timedelta(hours=71, minutes=59)) is False
    assert temporary_passwords.expired(db, user, at + timedelta(hours=72, minutes=1)) is True

    # An account made long ago whose password is reset today counts from today.
    _age(db, user, 24 * 30)
    reset = admin.post(f"/api/users/{user.id}/reset-password")
    assert reset.status_code == 200 and reset.json()["valid_hours"] == 72
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "user.password_reset")).one()
    db.refresh(user)
    assert temporary_passwords.made_at(db, user) == entry.created_at
    assert temporary_passwords.expired(db, user) is False
    admin.post("/api/auth/logout")
    r = _sign_in(client, user.email, reset.json()["password"])
    assert r.status_code == 200 and r.json()["must_change_password"] is True


def test_an_expired_password_is_made_good_by_a_reset_and_lifted_by_a_change(
    client, make_user, login, db
) -> None:
    user = make_user(email="late@example.test", must_change_password=True)
    _age(db, user, 100)
    assert _sign_in(client, user.email, PASSWORD).status_code == 401
    admin = login(make_user(Role.ADMIN))
    fresh = admin.post(f"/api/users/{user.id}/reset-password").json()["password"]
    admin.post("/api/auth/logout")
    assert _sign_in(client, user.email, fresh).status_code == 200
    changed = client.post(
        "/api/auth/password", json={"current_password": fresh, "new_password": NEW}
    )
    assert changed.status_code == 204, changed.text
    # Its owner's own now: time no longer counts.
    db.refresh(user)
    assert user.must_change_password is False
    assert temporary_passwords.expired(db, user, datetime.now(UTC) + timedelta(days=900)) is False


def test_an_expired_password_does_not_reach_the_second_step(client, make_user, db) -> None:
    from app import second_factor, totp

    user = make_user(must_change_password=True)
    user.totp_secret_enc = second_factor.encrypt_secret(totp.new_secret())
    user.totp_enabled_at = datetime.now(UTC)
    _age(db, user, 80)
    r = _sign_in(client, user.email, PASSWORD)
    assert r.status_code == 401 and r.json()["detail"] == temporary_passwords.EXPIRED
    assert second_factor.PENDING_COOKIE not in r.headers.get("set-cookie", "")


def test_from_the_servers_shell_an_account_gets_a_new_temporary_password(
    client, make_user, db, capsys
) -> None:
    """For the only administrator, whom nobody can reset in the application."""
    admin = make_user(Role.ADMIN, must_change_password=True)
    _age(db, admin, 200)
    assert _sign_in(client, admin.email, PASSWORD).status_code == 401

    assert seed.main(["temporary-password", admin.email.upper()]) == 0
    shown = capsys.readouterr()
    password = next(
        line.split(":", 1)[1].strip() for line in shown.out.splitlines() if "Password:" in line
    )
    assert len(password) >= 20 and "shown once" in shown.out and "72 hours" in shown.out
    assert password not in shown.err
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "user.password_reset")).one()
    assert entry.entity_id == str(admin.id) and entry.details == {"via": "command_line"}
    assert entry.actor_id is None and password not in str(entry.details)

    assert _sign_in(client, admin.email, PASSWORD).status_code == 401
    r = _sign_in(client, admin.email, password)
    assert r.status_code == 200 and r.json()["must_change_password"] is True


def test_the_shell_command_says_why_it_made_nothing(make_user, db, capsys) -> None:
    assert seed.main(["temporary-password", "ghost@example.test"]) == 1
    assert "No account has the address ghost@example.test" in capsys.readouterr().err
    sso = make_user(email="sso@example.test")
    sso.password_hash = None
    db.commit()
    assert seed.main(["temporary-password", "sso@example.test"]) == 1
    said = capsys.readouterr()
    assert "identity provider" in said.err and "Password:" not in said.out
    assert seed.main(["temporary-password"]) == 2
    assert "temporary-password EMAIL" in capsys.readouterr().err


def test_the_time_is_a_setting_with_bounds(monkeypatch, make_user, db) -> None:
    assert Settings.model_fields["temporary_password_hours"].default == 72
    with pytest.raises(ValueError):
        Settings(temporary_password_hours=0)
    user = make_user(must_change_password=True)
    _age(db, user, 30)
    assert temporary_passwords.expired(db, user) is False
    monkeypatch.setattr(get_settings(), "temporary_password_hours", 24)
    assert temporary_passwords.expired(db, user) is True


def test_the_guide_says_the_time_the_code_has() -> None:
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    hours = Settings.model_fields["temporary_password_hours"].default
    guide = re.sub(r"\s+", " ", (root / "docs" / "guide" / "install.md").read_text("utf-8"))
    assert f"**`RS_TEMPORARY_PASSWORD_HOURS`** (default `{hours}`, from 1 to 2160)" in guide
    assert "python -m app.seed temporary-password <email>" in guide
    assert temporary_passwords.EXPIRED.split(".")[0] in guide
    sign_in = re.sub(r"\s+", " ", (root / "deploy" / "README.md").read_text("utf-8"))
    assert f"`RS_TEMPORARY_PASSWORD_HOURS` (default `{hours}`)" in sign_in
    for name in ("compose.yaml", "deploy/docker-compose.coolify.yml"):
        assert "RS_TEMPORARY_PASSWORD_HOURS:" in (root / name).read_text(encoding="utf-8"), name


def test_a_password_from_the_shell_leaves_the_second_factor_in_place(
    client, make_user, db, capsys
) -> None:
    from app import second_factor, totp

    user = make_user()
    user.totp_secret_enc = second_factor.encrypt_secret(totp.new_secret())
    user.totp_enabled_at = datetime.now(UTC)
    db.commit()
    assert seed.main(["temporary-password", user.email]) == 0
    shown = capsys.readouterr().out
    password = next(
        line.split(":", 1)[1].strip() for line in shown.splitlines() if "Password:" in line
    )
    db.refresh(user)
    assert second_factor.enrolled(user)
    # The password alone is still only the first step.
    assert _sign_in(client, user.email, password).status_code == 202
