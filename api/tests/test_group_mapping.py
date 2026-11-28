"""Roles by the identity provider's groups: the mapping an administrator sets
(app/sign_in_settings.py, app/routers/sign_in.py) and what a sign-in makes of
it (app/federation.py)."""

from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import sign_in_settings
from app.config import get_settings
from app.federation import FederatedIdentity, SsoRejected, resolve
from app.models import AuditLog, Organization, User
from app.rbac import Role
from app.routers.oidc import finish_federated_sign_in

ISS = "https://idp.example.test"


def _identity(subject: str, groups, *, email: str = "", claim: str = "groups"):
    claims = {"sub": subject, claim: groups} if groups is not None else {"sub": subject}
    return FederatedIdentity(
        provider="oidc",
        issuer=ISS,
        subject=subject,
        email=email,
        email_verified=bool(email),
        claims=claims,
    )


def _map(db: Session, admin: User, *entries, enabled: bool = True, claim: str = "groups"):
    mapping = sign_in_settings.validate(
        db,
        sign_in_settings.GroupMapping(
            enabled=enabled,
            claim=claim,
            entries=tuple(sign_in_settings.GroupRole(*e) for e in entries),
        ),
    )
    sign_in_settings.save(db, mapping, admin)
    db.commit()


@pytest.fixture
def admin(make_user) -> User:
    return make_user(Role.ADMIN, email="admin@example.test")


def _linked(make_user, role: Role, email: str, subject: str, **kw) -> User:
    return make_user(role, email=email, oidc_issuer=ISS, oidc_subject=subject, **kw)


def _entries(db: Session, action: str) -> list[AuditLog]:
    db.expire_all()
    return list(db.scalars(select(AuditLog).where(AuditLog.action == action)))


def _error_of(response) -> str:
    return parse_qs(urlsplit(response.headers["location"]).query).get("error", [""])[0]


# ── The settings screen ─────────────────────────────────────────────────────


def test_only_an_administrator_reads_and_sets_the_mapping(client, make_user, login, admin) -> None:
    login(make_user(Role.LEAD, email="lead@example.test"))
    assert client.get("/api/sign-in/settings").status_code == 403
    r = client.put("/api/sign-in/group-mapping", json={"enabled": False, "entries": []})
    assert r.status_code == 403
    client.post("/api/auth/logout")
    login(admin)
    view = client.get("/api/sign-in/settings").json()
    assert view["oidc"]["enabled"] is False and view["saml"]["enabled"] is False
    assert view["saml"]["acs_url"].endswith("/api/auth/saml/acs")
    assert view["group_mapping"] == {"enabled": False, "claim": "groups", "entries": []}
    assert view["require_second_factor"] is False
    assert view["local_accounts"] == 2 and view["local_accounts_with_second_factor"] == 0


def test_a_mapping_is_checked_before_it_is_kept(client, login, admin, org, db) -> None:
    login(admin)

    def put(*entries, enabled=True, claim="groups"):
        return client.put(
            "/api/sign-in/group-mapping",
            json={"enabled": enabled, "claim": claim, "entries": list(entries)},
        )

    viewer_without_org = {"group": "clients", "role": "ClientViewer"}
    assert put(viewer_without_org).status_code == 422
    assert put({"group": "t", "role": "Tester", "organization_id": str(org.id)}).status_code == 422
    assert put({"group": "t", "role": "Tester"}, {"group": "t", "role": "Lead"}).status_code == 422
    assert put().status_code == 422  # switched on with nobody able to sign in
    missing = {
        "group": "c",
        "role": "ClientViewer",
        "organization_id": "0b0e9d0e-2b6f-4d57-9a55-3c1d0c3c9a11",
    }
    assert put(missing).status_code == 422
    assert put({"group": " ", "role": "Tester"}).status_code == 422
    assert put({"group": "t", "role": "Tester"}, claim=" ").status_code == 422
    assert _entries(db, "sign_in.group_mapping_change") == []

    r = put(
        {"group": "rs-admins", "role": "Admin"},
        {"group": "acme", "role": "ClientViewer", "organization_id": str(org.id)},
        claim="roles",
    )
    assert r.status_code == 200, r.text
    assert r.json()["entries"][1]["organization_name"] == "Acme Corp"
    (entry,) = _entries(db, "sign_in.group_mapping_change")
    assert entry.actor_id == admin.id
    assert entry.details["before"] == {"enabled": False, "claim": "groups", "entries": []}
    assert entry.details["after"]["claim"] == "roles"
    assert entry.details["after"]["entries"][1] == {
        "group": "acme",
        "role": "ClientViewer",
        "organization_id": str(org.id),
    }
    assert client.get("/api/sign-in/settings").json()["group_mapping"]["claim"] == "roles"
    # Switched off, the list stays for later.
    assert put({"group": "rs-admins", "role": "Admin"}, enabled=False).status_code == 200


# ── At a sign-in ────────────────────────────────────────────────────────────


def test_the_role_follows_the_groups_at_each_sign_in(db, make_user, admin) -> None:
    user = _linked(make_user, Role.TESTER, "ana@example.test", "s-ana")
    _map(db, admin, ("rs-leads", Role.LEAD), ("rs-testers", Role.TESTER))
    version = user.session_version

    got = resolve(db, _identity("s-ana", ["staff", "rs-leads"]), "203.0.113.7")
    db.commit()
    assert got.id == user.id and got.role == Role.LEAD
    assert got.session_version == version + 1  # what they may do changed
    (raised,) = _entries(db, "user.role_change")
    assert raised.actor_id is None and raised.ip == "203.0.113.7"
    assert raised.details == {
        "email": "ana@example.test",
        "via": "group_mapping",
        "provider": "oidc",
        "from": "Tester",
        "to": "Lead",
        "group": "rs-leads",
    }

    # Taken out of the group: lowered at the next sign-in.
    got = resolve(db, _identity("s-ana", ["rs-testers"]))
    db.commit()
    assert got.role == Role.TESTER
    assert len(_entries(db, "user.role_change")) == 2
    # The same groups again: nothing changes, nothing is written.
    resolve(db, _identity("s-ana", ["rs-testers"]))
    db.commit()
    assert len(_entries(db, "user.role_change")) == 2


def test_the_first_group_in_the_list_decides(db, make_user, admin) -> None:
    _linked(make_user, Role.TESTER, "ana@example.test", "s-ana")
    _map(db, admin, ("rs-testers", Role.TESTER), ("rs-leads", Role.LEAD))
    assert resolve(db, _identity("s-ana", ["rs-leads", "rs-testers"])).role == Role.TESTER


def test_no_mapped_group_means_no_access(db, make_user, admin) -> None:
    user = _linked(make_user, Role.LEAD, "lead@example.test", "s-lead")
    _map(db, admin, ("rs-leads", Role.LEAD))
    for groups in (["someone-else"], [], None, "rs-lead", 7):
        with pytest.raises(SsoRejected) as e:
            resolve(db, _identity("s-lead", groups))
        assert e.value.code == "sso_no_group" and e.value.user_id == user.id
        db.rollback()

    response = finish_federated_sign_in(db, _identity("s-lead", ["other"]), "198.51.100.2")
    assert _error_of(response) == "sso_no_group"
    assert "rs_session" not in response.headers.get("set-cookie", "")
    (refused,) = _entries(db, "auth.login_refused")
    assert refused.details == {"email": user.email, "method": "sso", "reason": "sso_no_group"}
    db.expire_all()
    assert db.get(User, user.id).role == Role.LEAD  # no default role either


def test_a_single_string_is_one_group(db, make_user, admin) -> None:
    _linked(make_user, Role.TESTER, "ana@example.test", "s-ana")
    _map(db, admin, ("rs-leads", Role.LEAD))
    assert resolve(db, _identity("s-ana", "rs-leads")).role == Role.LEAD


def test_the_last_administrator_keeps_the_role(db, admin) -> None:
    admin.oidc_issuer, admin.oidc_subject = ISS, "s-admin"
    db.commit()
    _map(db, admin, ("rs-testers", Role.TESTER))
    for groups in (["rs-testers"], []):
        got = resolve(db, _identity("s-admin", groups))
        db.commit()
        assert got.role == Role.ADMIN
    kept = _entries(db, "user.role_kept")
    assert [k.details["reason"] for k in kept] == ["last_admin", "last_admin"]
    assert kept[0].details["mapped_role"] == "Tester" and kept[1].details["group"] is None
    assert _entries(db, "user.role_change") == []


def test_an_administrator_who_is_not_the_last_follows_the_groups(db, make_user, admin) -> None:
    other = _linked(make_user, Role.ADMIN, "second@example.test", "s-2")
    _map(db, admin, ("rs-testers", Role.TESTER))
    assert resolve(db, _identity("s-2", ["rs-testers"])).role == Role.TESTER
    db.commit()
    db.expire_all()
    assert db.get(User, other.id).role == Role.TESTER


def test_a_mapped_developer_is_pinned_and_a_tester_is_not(db, make_user, admin, org) -> None:
    user = _linked(make_user, Role.TESTER, "dev@example.test", "s-dev")
    _map(db, admin, ("acme-devs", Role.DEVELOPER, org.id), ("testers", Role.TESTER))
    got = resolve(db, _identity("s-dev", ["acme-devs"]))
    db.commit()
    assert got.role == Role.DEVELOPER and got.organization_id == org.id
    assert _entries(db, "user.organization_change")[0].details["to"] == str(org.id)
    got = resolve(db, _identity("s-dev", ["testers"]))
    db.commit()
    assert got.role == Role.TESTER and got.organization_id is None
    assert user.id == got.id


def test_new_people_get_the_mapped_role_and_organization(db, admin, org, monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "oidc_auto_provision", True)
    _map(db, admin, ("acme", Role.CLIENT_VIEWER, org.id), ("staff", Role.TESTER))
    viewer = resolve(db, _identity("s-v", ["acme"], email="V@client.test"))
    db.commit()
    assert viewer.role == Role.CLIENT_VIEWER and viewer.organization_id == org.id
    created = [e for e in _entries(db, "user.create") if e.entity_id == str(viewer.id)]
    assert created[0].details == {
        "email": "v@client.test",
        "role": "ClientViewer",
        "via": "sso_auto_provision",
        "group": "acme",
        "organization_id": str(org.id),
    }
    with pytest.raises(SsoRejected) as e:
        resolve(db, _identity("s-x", ["nobody"], email="x@example.test"))
    assert e.value.code == "sso_no_group"
    db.rollback()
    assert db.scalar(select(User).where(User.email == "x@example.test")) is None


def test_without_auto_provisioning_a_group_creates_no_account(db, admin) -> None:
    _map(db, admin, ("staff", Role.TESTER))
    with pytest.raises(SsoRejected) as e:
        resolve(db, _identity("s-new", ["staff"], email="new@example.test"))
    assert e.value.code == "sso_not_provisioned"


def test_switched_off_the_mapping_changes_no_role(db, make_user, admin) -> None:
    _linked(make_user, Role.DEVELOPER, "dev@example.test", "s-dev")
    _map(db, admin, ("rs-admins", Role.ADMIN), enabled=False)
    assert resolve(db, _identity("s-dev", ["rs-admins"])).role == Role.DEVELOPER
    assert resolve(db, _identity("s-dev", [])).role == Role.DEVELOPER


def test_the_claim_is_the_one_the_administrator_names(db, make_user, admin) -> None:
    _linked(make_user, Role.TESTER, "ana@example.test", "s-ana")
    _map(db, admin, ("leads", Role.LEAD), claim="roles")
    assert resolve(db, _identity("s-ana", ["leads"], claim="roles")).role == Role.LEAD
    db.commit()
    with pytest.raises(SsoRejected):
        resolve(db, _identity("s-ana", ["leads"], claim="groups"))


def test_a_disabled_account_stays_out_whatever_its_groups(db, make_user, admin) -> None:
    _linked(make_user, Role.TESTER, "gone@example.test", "s-gone", is_active=False)
    _map(db, admin, ("rs-admins", Role.ADMIN))
    with pytest.raises(SsoRejected) as e:
        resolve(db, _identity("s-gone", ["rs-admins"]))
    assert e.value.code == "account_disabled"


def test_a_role_the_license_does_not_allow_refuses_the_sign_in(
    db, make_user, admin, org, community
) -> None:
    user = _linked(make_user, Role.TESTER, "ana@example.test", "s-ana")
    _map(db, admin, ("acme", Role.CLIENT_VIEWER, org.id))
    response = finish_federated_sign_in(db, _identity("s-ana", ["acme"]), "")
    assert _error_of(response) == "sso_license"
    db.expire_all()
    assert db.get(User, user.id).role == Role.TESTER
    assert _entries(db, "auth.login_refused")[0].details["reason"] == "sso_license"


def test_settings_name_the_mapped_organizations(client, login, admin, db) -> None:
    acme = Organization(name="Acme Corp", notes="")
    other = Organization(name="Globex", notes="")
    db.add_all([acme, other])
    db.commit()
    _map(db, admin, ("g", Role.CLIENT_VIEWER, other.id), ("d", Role.DEVELOPER))
    login(admin)
    entries = client.get("/api/sign-in/settings").json()["group_mapping"]["entries"]
    assert [(e["group"], e["organization_name"]) for e in entries] == [("g", "Globex"), ("d", None)]
