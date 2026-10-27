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
