"""A second factor required by role (roadmap P0-12, decision 4): on for
Admin, Lead and Tester on a new installation, suggested and not forced on
one from before; and the system check's rows for it and for the rule that
one installation serves one testing firm.

ASVS 5.0.0 V6.3.3: "either a multi-factor authentication mechanism or a
combination of single-factor authentication mechanisms, must be used in
order to access the application".
"""

from __future__ import annotations

import pytest

from app import report_identity, system_check
from app.config import get_settings
from app.deps import SECOND_FACTOR_REQUIRED
from app.main import create_app
from app.rbac import Role
from tests.test_second_factor import _enrol, clock  # noqa: F401  (a fixture)


@pytest.fixture
def roles(monkeypatch):
    """Set RS_SECOND_FACTOR_ROLES for a test, and put it back."""

    def _set(value: str) -> None:
        monkeypatch.setenv("RS_SECOND_FACTOR_ROLES", value)
        get_settings.cache_clear()

    yield _set
    monkeypatch.delenv("RS_SECOND_FACTOR_ROLES", raising=False)
    get_settings.cache_clear()


def test_a_role_that_is_named_sets_one_up_before_anything_else(
    client, make_user, login, roles
) -> None:
    roles("Admin,Lead,Tester")
    login(make_user(Role.TESTER))
    r = client.get("/api/projects")
    assert r.status_code == 403 and r.json()["detail"]["code"] == SECOND_FACTOR_REQUIRED
    me = client.get("/api/auth/me").json()
    assert me["must_enrol_second_factor"] is True and me["second_factor_suggested"] is False


def test_once_set_up_the_account_is_let_through(
    client,
    make_user,
    login,
    roles,
    clock,  # noqa: F811
) -> None:
    roles("Admin,Lead,Tester")
    login(make_user(Role.LEAD))
    _enrol(client, clock)
    assert client.get("/api/projects").status_code == 200


def test_a_role_that_is_not_named_is_not_held(client, make_user, login, roles, org) -> None:
    roles("Admin,Lead,Tester")
    login(make_user(Role.DEVELOPER, organization_id=org.id))
    assert client.get("/api/projects").status_code == 200
    me = client.get("/api/auth/me").json()
    assert me["must_enrol_second_factor"] is False and me["second_factor_suggested"] is False


def test_the_names_are_read_whatever_their_case_and_spacing(
    client, make_user, login, roles
) -> None:
    roles(" lead , TESTER ")
    assert get_settings().second_factor_role_names == {"Lead", "Tester"}
    login(make_user(Role.LEAD))
    assert client.get("/api/projects").status_code == 403


def test_a_name_that_is_no_role_stops_the_start(roles) -> None:
    roles("Admin,Leed")
    with pytest.raises(RuntimeError, match="RS_SECOND_FACTOR_ROLES names Leed"):
        create_app()


def test_where_no_role_is_named_it_is_suggested_and_nothing_is_refused(
    client,
    make_user,
    login,
    org,
    clock,  # noqa: F811
) -> None:
    assert get_settings().second_factor_roles == ""
    login(make_user(Role.TESTER))
    assert client.get("/api/projects").status_code == 200
    me = client.get("/api/auth/me").json()
    assert me["must_enrol_second_factor"] is False and me["second_factor_suggested"] is True
    _enrol(client, clock)
    assert client.get("/api/auth/me").json()["second_factor_suggested"] is False


def test_it_is_not_suggested_to_a_client_s_account(client, make_user, login, org) -> None:
    login(make_user(Role.CLIENT_VIEWER, organization_id=org.id))
    assert client.get("/api/auth/me").json()["second_factor_suggested"] is False


def test_the_sign_in_settings_say_which_roles(client, make_user, login, roles) -> None:
    login(make_user(Role.ADMIN))
    roles("Lead,Tester")
    assert client.get("/api/sign-in/settings").json()["second_factor_roles"] == ["Lead", "Tester"]


# ── The system check ────────────────────────────────────────────────────────


def test_the_check_warns_where_staff_are_not_asked_for_one(db, make_user, roles) -> None:
    make_user(Role.ADMIN)
    make_user(Role.TESTER)
    row = system_check._second_factor(db)
    assert row.state == system_check.WARNING
    assert "Not required of Admin, Lead, Tester accounts" in row.says
    assert "2 of the 2" in row.says
    assert "RS_SECOND_FACTOR_ROLES=Admin,Lead,Tester" in row.fix

    roles("Admin,Lead")
    row = system_check._second_factor(db)
    assert row.state == system_check.WARNING and "Not required of Tester accounts" in row.says

    roles("Admin,Lead,Tester")
    row = system_check._second_factor(db)
    assert row.state == system_check.OK
    assert "Required of Admin, Lead, Tester accounts" in row.says and "0 of the 2" in row.says


def test_the_check_is_content_where_every_account_is_asked(db, make_user, monkeypatch) -> None:
    make_user(Role.LEAD)
    monkeypatch.setenv("RS_REQUIRE_SECOND_FACTOR", "true")
    get_settings.cache_clear()
    try:
        row = system_check._second_factor(db)
        assert row.state == system_check.OK
        assert "Required of every account that has a password" in row.says
    finally:
        monkeypatch.delenv("RS_REQUIRE_SECOND_FACTOR")
        get_settings.cache_clear()


def test_the_check_leaves_accounts_of_an_identity_provider_to_it(db, make_user) -> None:
    lead = make_user(Role.LEAD)
    lead.password_hash = None
    db.commit()
    row = system_check._second_factor(db)
    assert row.state == system_check.OK
    assert "none of them has a password here" in row.says


def test_the_check_says_whose_installation_this_is(db, org, monkeypatch) -> None:
    monkeypatch.setattr(report_identity, "license_name", lambda db: "")
    row = system_check.one_firm(db)
    assert row.state == system_check.WARNING
    assert "Nothing states which testing firm this installation serves" in row.says
    assert "a second firm takes an installation of its own" in row.says

    held = report_identity.ensure_row(db)
    held.firm_name = "Harbour Security"
    db.commit()
    row = system_check.one_firm(db)
    assert row.state == system_check.OK
    assert "one testing firm: Harbour Security." in row.says
    assert "1 client organization(s)" in row.says
    assert "The license names" not in row.says

    monkeypatch.setattr(report_identity, "license_name", lambda db: "Harbour Group Ltd")
    row = system_check.one_firm(db)
    assert row.state == system_check.OK
    assert "The license names Harbour Group Ltd; its reports are issued as Harbour Security." in (
        row.says
    )


def test_both_rows_are_in_the_system_check(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    keys = [c["key"] for c in client.get("/api/system/checks").json()["checks"]]
    assert "second_factor" in keys and "one_firm" in keys
