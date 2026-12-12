import pytest
from sqlalchemy.orm import Session

from app.config import get_settings
from app.rbac import Role
from app.routers.oidc import SsoRejected, resolve_sso_user

ISS = "https://idp.example.test"


def test_links_existing_user_by_verified_email(db: Session, make_user) -> None:
    user = make_user(Role.LEAD, email="lead@example.test")
    got = resolve_sso_user(
        db, ISS, {"sub": "abc", "email": "Lead@example.test", "email_verified": True}
    )
    assert got.id == user.id and got.oidc_subject == "abc"
    assert got.role == Role.LEAD


def test_unverified_email_is_not_linked(db: Session, make_user) -> None:
    make_user(email="lead@example.test")
    with pytest.raises(SsoRejected) as e:
        resolve_sso_user(db, ISS, {"sub": "abc", "email": "lead@example.test"})
    assert e.value.code == "sso_email_unverified"


def test_unknown_user_rejected_without_auto_provision(db: Session) -> None:
    with pytest.raises(SsoRejected) as e:
        resolve_sso_user(db, ISS, {"sub": "x", "email": "n@example.test", "email_verified": True})
    assert e.value.code == "sso_not_provisioned"


def test_auto_provision_uses_default_role(db: Session, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "oidc_auto_provision", True)
    user = resolve_sso_user(
        db, ISS, {"sub": "x", "email": "N@example.test", "email_verified": True, "name": "N"}
    )
    assert user.role == Role.DEVELOPER and user.email == "n@example.test"


def test_existing_subject_wins_over_email(db: Session, make_user) -> None:
    user = make_user(oidc_issuer=ISS, oidc_subject="s1")
    got = resolve_sso_user(db, ISS, {"sub": "s1"})
    assert got.id == user.id


def test_disabled_user_rejected(db: Session, make_user) -> None:
    make_user(oidc_issuer=ISS, oidc_subject="s1", is_active=False)
    with pytest.raises(SsoRejected) as e:
        resolve_sso_user(db, ISS, {"sub": "s1"})
    assert e.value.code == "account_disabled"


def test_auto_provisioned_user_can_be_given_a_session_at_once(db: Session, monkeypatch) -> None:
    """The first SSO login failed: the session token was built from a user whose
    id and session version did not exist until the row was inserted."""
    from fastapi import Response

    from app.security import decode_session_token
    from app.sessions import issue_session

    monkeypatch.setattr(get_settings(), "oidc_auto_provision", True)
    user = resolve_sso_user(
        db, ISS, {"sub": "x", "email": "n@example.test", "email_verified": True}
    )
    assert user.id is not None and user.session_version == 0

    response = Response()
    issue_session(response, user, db, method="sso")
    db.commit()
    cookie = response.headers["set-cookie"].split("rs_session=", 1)[1].split(";", 1)[0]
    claims = decode_session_token(cookie)
    assert claims is not None and (claims.user_id, claims.version) == (user.id, 0)


def test_first_sso_login_is_signed_in(db: Session, monkeypatch, client) -> None:
    """Through the app: the cookie minted for a just-provisioned user works."""
    from fastapi import Response

    from app.sessions import issue_session

    monkeypatch.setattr(get_settings(), "oidc_auto_provision", True)
    user = resolve_sso_user(
        db, ISS, {"sub": "y", "email": "m@example.test", "email_verified": True}
    )
    response = Response()
    issue_session(response, user, db, method="sso")
    db.commit()
    cookie = response.headers["set-cookie"].split("rs_session=", 1)[1].split(";", 1)[0]
    client.cookies.set("rs_session", cookie)
    me = client.get("/api/auth/me")
    assert me.status_code == 200 and me.json()["email"] == "m@example.test"


def test_auto_provision_never_creates_an_unpinned_client_viewer(db: Session, monkeypatch) -> None:
    from app.models import User

    monkeypatch.setattr(get_settings(), "oidc_auto_provision", True)
    monkeypatch.setattr(get_settings(), "oidc_default_role", "ClientViewer")
    with pytest.raises(SsoRejected) as e:
        resolve_sso_user(db, ISS, {"sub": "x", "email": "n@example.test", "email_verified": True})
    assert e.value.code == "sso_not_provisioned"
    db.rollback()
    assert db.query(User).count() == 0


def test_sso_links_a_client_viewer_an_admin_created(
    db: Session, make_user, org, monkeypatch
) -> None:
    """The supported route for client SSO: the admin creates the pinned account,
    and the first SSO login links to it."""
    monkeypatch.setattr(get_settings(), "oidc_default_role", "ClientViewer")
    viewer = make_user(Role.CLIENT_VIEWER, email="v@client.test", organization_id=org.id)
    got = resolve_sso_user(db, ISS, {"sub": "v1", "email": "v@client.test", "email_verified": True})
    assert got.id == viewer.id and got.organization_id == org.id


def test_auto_provisioning_is_audited(db: Session, monkeypatch) -> None:
    from app.models import AuditLog

    monkeypatch.setattr(get_settings(), "oidc_auto_provision", True)
    user = resolve_sso_user(
        db, ISS, {"sub": "x", "email": "n@example.test", "email_verified": True}, "203.0.113.9"
    )
    db.commit()
    (entry,) = db.query(AuditLog).filter(AuditLog.action == "user.create").all()
    assert entry.entity_id == str(user.id) and entry.ip == "203.0.113.9"
    # The account is the entry's subject, by id: the address is not written.
    assert entry.details == {"role": "Developer", "via": "sso_auto_provision"}
