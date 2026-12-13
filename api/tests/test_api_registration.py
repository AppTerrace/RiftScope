"""A property a registration does not offer, and a password too short
(app/scanning/api_registration.py), against ``register_api.py``: what is
found where the registration keeps what it was not asked for or takes a
password of seven characters, that nothing is found where it does not, what
is refused without both keys, the bound, and that the accounts it leaves are
named."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.enums import Confidence, DestructiveClass, Severity, TargetAuthKind
from app.reporting.mitigation import mitigation_for
from app.scanning import api_attacks, api_registration, attacks, check_registry, exchanges
from app.scanning.access_matrix import Account
from app.scanning.api_attacks import ApiFunction, BodyField
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from tests.register_api import ALICE, Api, serving

REGISTER = ApiFunction(
    "POST",
    "/users/register",
    body=(
        BodyField("username", required=True),
        BodyField("password", required=True, secret=True),
        BodyField("email", format="email"),
    ),
)
ACCESS = DestructiveClass.API_ACCESS_CONTROL


def _run(api: Api, *, destructive: bool = True, signs_in: bool = True):
    now = datetime.now(UTC)
    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={
            "login_url": f"{api.url}/login",
            "login_format": "json",
            "username_field": "username",
            "password_field": "password",
            "username": ALICE[0],
            "prefetch_login": False,
            "logged_in_url": f"{api.url}/me",
            "logged_in_contains": ALICE[0],
        },
        secret={"password": ALICE[1]},
    )
    own = AuthSession(spec, api.url)
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=destructive,
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=8.0,
        auth=own,
    )
    client.prepare()
    accounts = [Account("primary", 50, own, own=True, name=ALICE[0])] if signs_in else []
    return client, accounts


def _said(client) -> str:
    return " ".join(attacks.notes_for(client, ACCESS))


def test_a_registration_that_keeps_admin_is_found_and_the_account_is_named() -> None:
    with serving(Api(takes=frozenset({"admin"}))) as api:
        client, accounts = _run(api)
        before = client.request_count
        (finding,) = list(api_registration.check(client, api.url, [REGISTER], accounts))
        assert finding.title == "Registration takes a property it does not offer ('admin')"
        assert (finding.cwe, finding.severity, finding.confidence) == (
            "CWE-915",
            Severity.CRITICAL,
            Confidence.HIGH,
        )
        assert (finding.endpoint, finding.param) == ("/users/register", "admin")
        # Two accounts: one as specified, one that asked to be an administrator.
        made = api.registered
        assert [u["admin"] for u in made] == [False, True]
        assert all(u["username"].startswith("riftscope") for u in made)
        # The one that was given it is named, for a person to remove.
        assert (
            f"THE ACCOUNT '{made[1]['username']}' NOW EXISTS ON THE TARGET" in finding.description
        )
        assert "the page that says who is signed in" in finding.evidence
        assert "admin = true" in finding.evidence and "admin = false" in finding.evidence
        said = _said(client)
        assert "2 ACCOUNT(S) WERE REGISTERED" in said and "STAY ON THE TARGET" in said
        assert made[0]["username"] in said and made[1]["username"] in said
        # No password of theirs is written anywhere.
        for user in made:
            assert user["password"] not in finding.evidence + finding.description + said
        # The scan's own account was not touched, and the bound held.
        assert api.users[ALICE[0]]["admin"] is False
        assert client.request_count - before <= api_registration.REQUEST_BOUND
        assert finding.proof


def test_a_role_is_asked_for_where_admin_is_not_taken() -> None:
    with serving(Api(takes=frozenset({"role"}))) as api:
        client, accounts = _run(api)
        (finding,) = list(api_registration.check(client, api.url, [REGISTER], accounts))
        assert finding.param == "role" and '"admin"' in finding.evidence
        assert '"customer"' in finding.evidence
        # Three accounts: as specified, and one for each property. The
        # password of seven characters was refused, and made none.
        assert len(api.registered) == api_registration.MAX_ACCOUNTS - 1 == 3
        assert "3 ACCOUNT(S) WERE REGISTERED" in _said(client)


def test_a_registration_that_takes_only_what_it_states_shows_nothing() -> None:
    with serving(Api()) as api:
        client, accounts = _run(api)
        assert list(api_registration.check(client, api.url, [REGISTER], accounts)) == []
        assert [u["admin"] for u in api.registered] == [False, False, False]
        # What it left is said all the same.
        assert "3 ACCOUNT(S) WERE REGISTERED" in _said(client)


def test_a_registration_that_refuses_what_it_does_not_state_makes_one_account() -> None:
    with serving(Api(strict=True)) as api:
        client, accounts = _run(api)
        assert list(api_registration.check(client, api.url, [REGISTER], accounts)) == []
        assert len(api.registered) == 1
        assert "1 ACCOUNT(S) WERE REGISTERED" in _said(client)


def test_an_answer_that_hands_the_body_back_is_not_proof() -> None:
    """Without a page to read, only the registration's answer is left — and
    one that repeats what it was sent says nothing of what was kept."""
    with serving(Api(echoes=True)) as api:
        client, _accounts = _run(api, signs_in=False)
        assert list(api_registration.check(client, api.url, [REGISTER], [])) == []
        assert "could not be read" in _said(client)
        assert [u["admin"] for u in api.registered] == [False, False, False]


def test_without_both_keys_nobody_is_registered() -> None:
    with serving(Api(takes=frozenset({"admin"}))) as api:
        client, accounts = _run(api, destructive=False)
        assert list(api_registration.check(client, api.url, [REGISTER], accounts)) == []
        assert api.registered == [] and ("POST", "/users/register") not in api.received


def test_which_functions_register() -> None:
    password = BodyField("password", secret=True)
    name = BodyField("username")
    assert api_registration.registers(REGISTER)
    assert api_registration.registers(ApiFunction("POST", "/api/Users", body=(name, password)))
    assert api_registration.registers(ApiFunction("POST", "/signup/", body=(name, password)))
    # Not a registration: no password stated, a placeholder, another method,
    # another kind of thing.
    assert not api_registration.registers(ApiFunction("POST", "/users", body=(name,)))
    assert not api_registration.registers(
        ApiFunction("POST", "/users/{id}/password", body=(password,))
    )
    assert not api_registration.registers(ApiFunction("PUT", "/users", body=(name, password)))
    assert not api_registration.registers(ApiFunction("POST", "/notes", body=(name, password)))
    assert not api_registration.registers(ApiFunction("POST", "/users/register"))
    assert api_registration.planned([ApiFunction("GET", "/users"), REGISTER]) is REGISTER
    assert api_registration.planned([ApiFunction("GET", "/users")]) is None


def test_the_class_bound_counts_the_registrations() -> None:
    assert api_registration.REQUEST_BOUND == api_attacks.REGISTRATION_REQUESTS
    assert api_registration.MAX_ACCOUNTS == api_attacks.MAX_REGISTRATIONS == 4
    assert api_registration.MAX_PROPERTIES == 2
    effects = api_attacks.EFFECTS[ACCESS]
    assert "UP TO 4 ACCOUNTS ARE MADE AND STAY ON THE TARGET" in effects
    assert "a made-up password of seven characters" in effects


@pytest.mark.parametrize(
    ("shown", "asked"),
    [
        ({"admin": False}, [("admin", True), ("role", "admin")]),
        ({"is_admin": False, "role": "user"}, [("is_admin", True), ("role", "admin")]),
        ({"role": "admin"}, [("admin", True), ("role", "admin")]),
        ({}, [("admin", True), ("role", "admin")]),
    ],
)
def test_what_is_asked_for_is_what_an_account_shows_then_the_usual_two(shown, asked) -> None:
    class First:
        echo: dict = {}
        own = shown

    assert api_registration._candidates(REGISTER, First()) == asked  # type: ignore[arg-type]


# ── A password of seven characters (WSTG-ATHN-07) ────────────────────────────

SHORT = "api_access_control.registration_accepts_short_password"


def _short(found: list) -> list:
    return [f for f in found if f.check == SHORT]


def test_a_registration_that_takes_a_password_of_seven_characters_is_found() -> None:
    with serving(Api(min_password=0)) as api:
        client, accounts = _run(api)
        before = client.request_count
        (finding,) = list(api_registration.check(client, api.url, [REGISTER], accounts))
        assert finding.check == SHORT
        assert finding.title == "Registration accepts a password of 7 characters"
        assert (finding.cwe, finding.severity, finding.confidence) == (
            "CWE-521",
            Severity.MEDIUM,
            Confidence.HIGH,
        )
        assert (finding.endpoint, finding.param) == ("/users/register", "password")
        # The second account is the one: its password has one character of
        # each kind, so that only a rule of length could have refused it.
        made = api.registered
        short = made[1]["password"]
        assert len(short) == api_registration.SHORT_PASSWORD == 7
        assert all(len(u["password"]) >= 8 for n, u in enumerate(made) if n != 1)
        assert any(c.isupper() for c in short) and any(c.islower() for c in short)
        assert any(c.isdigit() for c in short) and any(not c.isalnum() for c in short)
        name = made[1]["username"]
        assert f"THE ACCOUNT '{name}' NOW EXISTS ON THE TARGET" in finding.description
        assert "V6.2.1" in finding.description
        assert f"the account '{name}' then signed in with it" in finding.evidence
        # Four accounts in all, the most a run makes, and each is named.
        said = _said(client)
        assert len(made) == api_registration.MAX_ACCOUNTS
        assert "4 ACCOUNT(S) WERE REGISTERED" in said and name in said
        # The password is written nowhere: not in the finding, not in what the
        # run says, not in the exchange kept as proof.
        assert short not in finding.evidence + finding.description + finding.remediation + said
        assert finding.proof
        for n, p in enumerate(finding.proof):
            assert short not in str(exchanges.stored(p, client.masked, n))
        assert client.request_count - before <= api_registration.REQUEST_BOUND


def test_a_registration_that_refuses_a_password_of_seven_characters_makes_no_account() -> None:
    with serving(Api()) as api:
        client, accounts = _run(api)
        assert list(api_registration.check(client, api.url, [REGISTER], accounts)) == []
        # It was asked (four registrations sent) and refused: no account holds
        # a password shorter than eight characters.
        assert api.received.count(("POST", "/users/register")) == api_registration.MAX_ACCOUNTS
        assert len(api.registered) == api_registration.MAX_ACCOUNTS - 1
        assert all(len(u["password"]) >= 8 for u in api.registered)


@pytest.mark.parametrize("signs_in", [True, False])
def test_a_refusal_sent_with_200_is_not_taken_for_a_password_kept(signs_in: bool) -> None:
    """``{"message": "At least 8 characters, please"}`` with 200: the account
    that was not made cannot be signed in where the first could, and without
    a login the answer is not the one the first registration got."""
    with serving(Api(soft=True)) as api:
        client, accounts = _run(api, signs_in=signs_in)
        found = list(api_registration.check(client, api.url, [REGISTER], accounts))
        assert _short(found) == []
        assert all(len(u["password"]) >= 8 for u in api.registered)
        assert "not reported" in _said(client)


@pytest.mark.parametrize(
    ("confirms", "signs_in", "why"),
    [
        (True, True, "Neither this account nor the one registered as specified"),
        (False, False, "The scan does not send a login of its own"),
    ],
)
def test_where_no_new_account_can_be_signed_in_the_answer_is_a_lead(
    confirms: bool, signs_in: bool, why: str
) -> None:
    with serving(Api(min_password=0, confirms=confirms)) as api:
        client, accounts = _run(api, signs_in=signs_in)
        found = list(api_registration.check(client, api.url, [REGISTER], accounts))
        (finding,) = _short(found)
        assert finding.confidence == Confidence.MEDIUM
        assert why in finding.description
        assert "was not signed in with it" in finding.evidence
        short = api.registered[1]["password"]
        assert len(short) == 7
        for n, p in enumerate(finding.proof):
            assert short not in str(exchanges.stored(p, client.masked, n))


def test_the_registry_and_the_testing_guide_know_the_short_password_finding() -> None:
    from types import SimpleNamespace

    from app import methodology

    entry = check_registry.get(SHORT)
    assert entry is not None and entry.test_class == ACCESS.value
    assert entry.cwe == ("CWE-521",) and entry.wstg == ("WSTG-ATHN-07",)
    case = methodology.by_id()["WSTG-ATHN-07"]
    assert [(s.key, s.cwes, s.subtest) for s in case.sources] == [
        (ACCESS.value, ("CWE-521",), "registration")
    ]

    def filed(title: str, cwe: str, param: str = "") -> SimpleNamespace:
        return SimpleNamespace(
            test_case_id=None,
            test_class=ACCESS.value,
            cwe=cwe,
            title=title,
            param=param,
            evidence="",
        )

    short = filed("Registration accepts a password of 7 characters", "CWE-521", "password")
    assert methodology._finding_is_of(short, case)
    # A property a registration took is the registration case's as well as
    # the property cases'; one the property test found on an object that
    # exists is not the registration case's.
    registering = methodology.by_id()["WSTG-IDNT-02"]
    taken = filed("Registration takes a property it does not offer ('admin')", "CWE-915")
    written = filed("API function sets properties its specification does not offer", "CWE-915")
    assert methodology._finding_is_of(taken, registering)
    assert not methodology._finding_is_of(written, registering)
    for other in ("API3:2023", "WSTG-ATHZ-03"):
        assert methodology._finding_is_of(taken, methodology.by_id()[other])
        assert methodology._finding_is_of(written, methodology.by_id()[other])


@pytest.mark.parametrize("lang", ["en", "id"])
def test_the_short_password_finding_gets_advice_of_its_own(lang: str) -> None:
    with serving(Api(min_password=0)) as api:
        client, accounts = _run(api)
        (f,) = list(api_registration.check(client, api.url, [REGISTER], accounts))
        advice = mitigation_for(
            {
                "title": f.title,
                "description": f.description,
                "severity": f.severity.value,
                "cwe": f.cwe,
                "cve": "",
                "param": f.param,
                "endpoint": f.endpoint,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "references": [],
                "test_class": ACCESS.value,
                "base_url": api.url,
                "target_hostname": "127.0.0.1",
            },
            None,
            lang,
        )
    assert advice["source"] == "playbook"
    for field in ("title", "short_term", "permanent_fix", "action"):
        assert advice[field].strip() and not advice[field].startswith("mit."), field
    assert "'password'" in advice["short_term"]
    (step,) = advice["verify"]
    assert "/users/register" in step["run"] and "Ab1!cd2" in step["run"] and step["expect"]
