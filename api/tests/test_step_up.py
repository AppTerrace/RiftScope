"""Confirming who is signed in before an action that cannot be taken back or
that hands out access (roadmap P0-12, decision 4): deleting a project,
granting destructive testing, making an API token.

ASVS 5.0.0 V7.5.3, a Level 3 requirement, taken here by the owner's
decision: "the application requires further authentication with at least
one factor or secondary verification before performing highly sensitive
transactions or operations".
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app import keys, totp
from app.config import get_settings
from app.db import get_sessionmaker
from app.deps import STEP_UP_REQUIRED
from app.models import ApiToken, AuditLog, Project, User, UserSession
from app.rbac import Role
from tests.conftest import PASSWORD
from tests.test_second_factor import _enrol, _wrong, clock  # noqa: F401  (a fixture)


def _aged(client, user: User, minutes: float) -> None:
    """Give ``client`` the session ``user`` would hold had they signed in
    ``minutes`` ago: the same note, issued then."""
    settings = get_settings()
    then = datetime.now(UTC) - timedelta(minutes=minutes)
    # The record of the session they hold (their latest), or one begun for
    # an account that did not sign in here: only the time the note says it
    # was issued differs.
    with get_sessionmaker()() as own:
        record = own.scalars(
            select(UserSession)
            .where(UserSession.user_id == user.id, UserSession.ended_at.is_(None))
            .order_by(UserSession.created_at.desc())
        ).first()
        if record is None:
            now = datetime.now(UTC)
            record = UserSession(
                id=uuid.uuid4(),
                user_id=user.id,
                session_version=user.session_version,
                method="sso",
                created_at=now,
                last_seen_at=now,
                expires_at=now + timedelta(minutes=settings.session_ttl_minutes),
            )
            own.add(record)
            own.commit()
        session_id = str(record.id)
    # In place of the sign-in's cookie, not beside it.
    client.cookies.clear()
    client.cookies.set(
        settings.session_cookie,
        keys.sign_note(
            keys.SESSION_NOTE,
            {
                "sub": str(user.id),
                "ver": user.session_version,
                "sid": session_id,
                "iat": then,
                "exp": then + timedelta(minutes=settings.session_ttl_minutes),
            },
        ),
    )


def _token(client):
    return client.post("/api/tokens", json={"name": "ci"})


def _asked(response, method: str) -> None:
    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail["code"] == STEP_UP_REQUIRED and detail["method"] == method


def test_a_fresh_sign_in_is_not_asked_again(client, make_user, login) -> None:
    login(make_user(Role.TESTER))
    assert _token(client).status_code == 201


def test_an_older_sign_in_confirms_with_the_password_where_there_is_no_factor(
    client, db, make_user, login
) -> None:
    user = make_user(Role.TESTER)
    login(user)
    db.refresh(user)
    signed_in_at = user.last_login_at
    _aged(client, user, 11)
    _asked(_token(client), "password")
    assert db.scalars(select(ApiToken)).all() == []

    wrong = client.post("/api/auth/step-up", json={"password": "not-the-password-1"})
    assert wrong.status_code == 400
    _asked(_token(client), "password")
    db.refresh(user)
    assert user.failed_logins == 1  # counted, as a wrong sign-in is

    assert client.post("/api/auth/step-up", json={"password": PASSWORD}).status_code == 204
    assert _token(client).status_code == 201
    db.expire_all()
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "auth.step_up")).one()
    assert entry.actor_id == user.id and entry.details == {"method": "password"}
    # A confirmation is not a sign-in.
    assert db.get(User, user.id).last_login_at == signed_in_at


def test_with_a_second_factor_it_is_a_code_and_the_password_is_not_enough(
    client,
    db,
    make_user,
    login,
    clock,  # noqa: F811
) -> None:
    user = make_user(Role.LEAD)
    login(user)
    secret, codes = _enrol(client, clock)
    db.refresh(user)
    _aged(client, user, 30)
    _asked(_token(client), "code")

    assert client.post("/api/auth/step-up", json={"password": PASSWORD}).status_code == 422
    clock["step"] += 1
    wrong = client.post("/api/auth/step-up", json={"code": _wrong(secret, clock["step"])})
    assert wrong.status_code == 400
    _asked(_token(client), "code")

    right = client.post("/api/auth/step-up", json={"code": totp.code_for(secret, clock["step"])})
    assert right.status_code == 204
    assert _token(client).status_code == 201

    # A recovery code confirms too, once.
    _aged(client, user, 30)
    assert client.post("/api/auth/step-up", json={"code": codes[0]}).status_code == 204
    _aged(client, user, 30)
    assert client.post("/api/auth/step-up", json={"code": codes[0]}).status_code == 400


def test_an_account_of_an_identity_provider_confirms_by_signing_in_again(
    client, db, make_user
) -> None:
    user = make_user(Role.LEAD)
    user.password_hash = None
    db.commit()
    client.headers["X-RiftScope-CSRF"] = "1"
    _aged(client, user, 11)
    _asked(_token(client), "sign_in")
    assert client.post("/api/auth/step-up", json={"password": PASSWORD}).status_code == 409
    # A session issued now, as a new sign-in through the provider gives.
    _aged(client, user, 0)
    assert _token(client).status_code == 201


def test_deleting_a_project_and_granting_destructive_testing_ask_too(
    client, db, make_user, login, make_project
) -> None:
    project_id = make_project().id
    admin = make_user(Role.ADMIN)
    login(admin)
    _aged(client, admin, 11)
    _asked(client.post(f"/api/projects/{project_id}/destructive-authorization"), "password")
    _asked(client.delete(f"/api/projects/{project_id}"), "password")
    db.expire_all()
    still = db.get(Project, project_id)
    assert still is not None and still.allow_destructive is False

    assert client.post("/api/auth/step-up", json={"password": PASSWORD}).status_code == 204
    assert client.delete(f"/api/projects/{project_id}").status_code == 204
    db.expire_all()
    assert db.get(Project, project_id) is None


def test_what_else_a_session_does_is_not_asked_about(client, make_user, login, make_project):
    project = make_project()
    lead = make_user(Role.LEAD)
    login(lead)
    _aged(client, lead, 400)
    assert client.get(f"/api/projects/{project.id}").status_code == 200
    assert client.patch(f"/api/projects/{project.id}", json={"pic": "N. Person"}).status_code == 200


def test_the_window_is_the_installation_s_setting(client, make_user, login, monkeypatch) -> None:
    user = make_user(Role.TESTER)
    login(user)
    _aged(client, user, 5)
    assert _token(client).status_code == 201  # inside the ten minutes of the default
    monkeypatch.setenv("RS_STEP_UP_MINUTES", "3")
    get_settings.cache_clear()
    try:
        _asked(client.post("/api/tokens", json={"name": "ci-2"}), "password")
    finally:
        monkeypatch.delenv("RS_STEP_UP_MINUTES")
        get_settings.cache_clear()


@pytest.mark.parametrize("body", [{}, {"code": ""}, {"password": ""}])
def test_a_confirmation_with_nothing_in_it_is_refused(client, make_user, login, body) -> None:
    login(make_user(Role.TESTER))
    assert client.post("/api/auth/step-up", json=body).status_code == 422
