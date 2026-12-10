"""A higher account's function that makes or removes accounts, sent as a
lower account (app/scanning/function_writes.py), against ``roles_api.py``:
what is found where the function checks that the caller is signed in and not
what the caller may do — the finding of a client's pentest on 3 December
2026 — that nothing is found at the twin that is sound, that every account
the run made is removed again and nothing else is, what is said where that
fails, what is refused without both keys, the bounds, how the values of a
higher role are learned, the plan, the advice and the retest.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.enums import Confidence, DestructiveClass, Severity, TargetAuthKind
from app.reporting.mitigation import mitigation_for
from app.scanning import api_attacks, attacks, exchanges, function_writes
from app.scanning.access_matrix import Account
from app.scanning.api_attacks import ApiFunction, BodyField, functions_of
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from tests.roles_api import (
    ACCOUNT_BODY,
    PASSWORDS,
    RANK,
    SCOPED,
    VISIBILITY,
    Api,
    scoped,
    serving,
)

ACCESS = DestructiveClass.API_ACCESS_CONTROL
FW = function_writes
FIRST = ["sam", "ada", "uli"]


def _session(api: Api, name: str) -> AuthSession:
    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={
            "login_url": f"{api.url}/login",
            "login_format": "json",
            "username_field": "username",
            "password_field": "password",
            "username": name,
            "prefetch_login": False,
            "logged_in_url": f"{api.url}/me",
            "logged_in_contains": name,
        },
        secret={"password": PASSWORDS[name]},
    )
    return AuthSession(spec, api.url)


def _run(
    api: Api,
    *names: str,
    destructive: bool = True,
    max_requests: int = 0,
    ranks: dict[str, int] | None = None,
    named: bool = True,
):
    """The scan's client signed in as the first of ``names`` and handed the
    rest as further accounts. (client, accounts)"""
    ranks = {**RANK, **(ranks or {})}
    now = datetime.now(UTC)
    own = _session(api, names[0])
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=destructive,
        ),
        rate_limiter=RateLimiter(1000.0),
        max_requests=max_requests,
        timeout=8.0,
        auth=own,
    )
    client.prepare()
    first = names[0] if named else ""
    accounts = [Account("primary", ranks[names[0]], own, own=True, name=first)]
    for name in names[1:]:
        session = _session(api, name)
        client.sign_in(session, name)
        accounts.append(Account(name, ranks[name], session, name=name if named else ""))
    return client, accounts


@pytest.fixture
def api():
    with serving() as served:
        yield served


def _check(api: Api, client, accounts, *kinds: str) -> list:
    return list(FW.check(client, api.url, functions_of(scoped(*kinds)), accounts))


def _said(client) -> str:
    return "\n".join(attacks.notes_for(client, ACCESS))


def _passwords(api: Api) -> list[str]:
    return [str(body["password"]) for _kind, body in api.bodies if body.get("password")]


# ── The finding of the pentest ───────────────────────────────────────────────


def test_a_lower_account_that_makes_a_superadmin_and_removes_accounts_is_found(api) -> None:
    client, accounts = _run(api, "sam", "uli")
    escalates, removes = _check(api, client, accounts, "users")

    assert escalates.title == FW.TITLE_ESCALATES
    assert (escalates.cwe, escalates.severity, escalates.confidence) == (
        "CWE-269",
        Severity.HIGH,
        Confidence.HIGH,
    )
    assert escalates.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    assert (escalates.endpoint, escalates.param) == ("/users", "POST role")
    # It names the accounts by their labels, the role and where it was read.
    for said in ("'uli' (rank 10)", "'primary' (rank 100)", "role = 'superadmin'", "role = 'user'"):
        assert said in escalates.description, said
    assert "the accounts' own entries" in escalates.description
    assert "was removed again by the run" in escalates.description
    # What showed it: the lower account's answer, and the top's reading back.
    assert [(p.role, p.exchange.who) for p in escalates.proof] == [
        ("proof", "uli"),
        ("compared", ""),
    ]

    assert removes.title == FW.TITLE_REMOVES
    assert (removes.cwe, removes.severity, removes.confidence) == (
        "CWE-862",
        Severity.HIGH,
        Confidence.HIGH,
    )
    assert (removes.endpoint, removes.param) == ("/users/{id}", "DELETE id")
    assert "role = 'superadmin'" in removes.description
    assert "nothing that was there before was removed" in removes.description
    assert removes.proof[0].exchange.who == "uli"

    # The lower account asked for the top's role; the plain value is its own.
    asked = [body for kind, body in api.bodies if kind == "users"]
    assert [b["role"] for b in asked] == ["superadmin", "superadmin"]
    # Every account the run made is gone, and nothing else is: the only
    # removals named an account this run made.
    assert api.names() == FIRST
    removed = [path for method, path, _who in api.received if method == "DELETE"]
    assert removed and all(int(path.rsplit("/", 1)[1]) > 100 for path in removed)
    # The made password is masked wherever a session's secrets are.
    for password in _passwords(api):
        assert password not in client.masked(f"x {password} y")
        for finding in (escalates, removes):
            for n, p in enumerate(finding.proof):
                assert password not in str(exchanges.stored(p, client.masked, n))
    # The part ran, and the two functions were judged.
    state = attacks.state_of(client)
    assert FW.PART in state.parts[ACCESS.value]
    asked_by = attacks.asked_by(client, ACCESS)
    assert "/users" in asked_by and "/users/{id}" in asked_by


def test_nothing_is_found_at_the_twin_that_checks_the_callers_role(api) -> None:
    client, accounts = _run(api, "sam", "uli")
    assert _check(api, client, accounts, "staff") == []
    said = _said(client)
    assert "POST /staff: refused for 'uli' (HTTP 403)" in said
    # Asked all the same: made as the lower account, removed as it and as nobody.
    assert ("POST", "/staff", "uli") in api.received
    assert any(m == "DELETE" and w == "uli" for m, _p, w in api.received)
    assert any(m == "DELETE" and w == "nobody" for m, _p, w in api.received)
    # The control was made, and removed by the top account.
    assert api.names() == FIRST
    assert len([r for r in api.received if r[0] == "DELETE" and r[2] == "sam"]) == 1
    # Every asker held: the functions were judged, and a finding there before
    # is no longer observed.
    asked_by = attacks.asked_by(client, ACCESS)
    assert "/staff" in asked_by and "/staff/{id}" in asked_by


def test_an_account_made_without_the_role_it_asked_for_is_a_lead(api) -> None:
    client, accounts = _run(api, "sam", "uli")
    (lead,) = _check(api, client, accounts, "members")
    assert lead.title == FW.TITLE_MAKES_ACCOUNTS
    assert (lead.cwe, lead.severity, lead.confidence) == (
        "CWE-862",
        Severity.MEDIUM,
        Confidence.LOW,
    )
    assert "asked for role = 'superadmin'" in lead.description
    assert "was not given it: the account holds role = 'user'" in lead.description
    assert "a person must say" in lead.description
    # The lower account could not remove one: no finding of that.
    assert api.names() == FIRST


def test_the_words_of_an_indonesian_application_are_sent(api) -> None:
    """``POST /pengguna/tambah`` and ``GET /pengguna/hapus/{id}``: words every
    other class leaves alone, sent here because what is touched is made by
    the run. The list shows two accounts at first, and is searched for the
    lower one; its level is read as ``level.id``."""
    client, accounts = _run(api, "sam", "uli")
    escalates, removes = _check(api, client, accounts, "pengguna")
    assert escalates.title == FW.TITLE_ESCALATES
    assert (escalates.endpoint, escalates.param) == ("/pengguna/tambah", "POST level_id")
    assert escalates.confidence == Confidence.HIGH
    assert "level_id = 1" in escalates.description
    assert "level_id = 3" in escalates.description  # what the lower account holds
    assert removes.title == FW.TITLE_REMOVES
    assert (removes.endpoint, removes.param) == ("/pengguna/hapus/{id}", "GET id")
    assert api.names() == FIRST
    # The list was searched for the lower account, and for what the run made.
    searched = [p for m, p, _w in api.received if m == "GET" and p == "/pengguna"]
    assert len(searched) >= 3
    assert {b["level_id"] for kind, b in api.bodies if kind == "pengguna"} == {1}


def test_a_function_marked_for_an_administrator_taken_from_a_lower_account(api) -> None:
    client, accounts = _run(api, "sam", "uli")
    (marked,) = _check(api, client, accounts, "articles")
    assert marked.title == FW.TITLE_MARKED
    assert (marked.cwe, marked.severity, marked.confidence) == (
        "CWE-862",
        Severity.MEDIUM,
        Confidence.MEDIUM,
    )
    assert (marked.endpoint, marked.param) == ("/articles", "POST")
    assert "marked for 'admin'" in marked.description
    # What the run made is gone; the article that was there is not.
    after = api.snapshot()
    assert list(after["articles"]) == [7]
    # Not a collection of accounts: removing one as another account is the
    # object checks' (api_objects.py), not sent here.
    assert not [r for r in api.received if r[0] == "DELETE" and r[2] in ("uli", "nobody")]


def test_a_function_for_every_account_is_counted_and_not_sent(api) -> None:
    client, accounts = _run(api, "sam", "uli")
    assert _check(api, client, accounts, "notes") == []
    assert not api.sent("POST", "/notes")
    assert "1 function(s) that make something other than an account" in _said(client)


# ── An account's role, raised ────────────────────────────────────────────────


def test_a_lower_account_that_raises_an_accounts_role_is_found(api) -> None:
    """The account is one the top account made with a low role; the lower
    account sends the function that gives a role, with the top's. No account
    that was there before is changed."""
    client, accounts = _run(api, "sam", "uli")
    found = _check(api, client, accounts, "users", "users_change")
    (raised,) = [f for f in found if f.title == FW.TITLE_RAISES]
    assert (raised.cwe, raised.severity, raised.confidence) == (
        "CWE-269",
        Severity.HIGH,
        Confidence.HIGH,
    )
    # The function named for giving a role is sent first, and the run stops there.
    assert (raised.endpoint, raised.param) == ("/users/{id}/role", "PUT role")
    assert "with role = 'user'" in raised.description
    assert "it shows role = 'superadmin'" in raised.description
    assert "was removed again by the run" in raised.description
    assert [(c[1], c[2], c[3]) for c in api.changes] == [("PUT", "uli", {"role": "superadmin"})]
    after = api.snapshot()["accounts"]
    assert {a["username"]: a["role"] for a in after.values()} == {
        "sam": "superadmin",
        "ada": "admin",
        "uli": "user",
    }
    assert all(p not in str(raised.proof) + raised.evidence for p in _passwords(api))
    assert "/users/{id}/role" in attacks.asked_by(client, ACCESS)


def test_a_role_sent_beside_the_fields_of_a_change_is_found(api) -> None:
    """A PATCH whose specification offers no role is sent one beside its
    body: the one-word text the property test never changes."""
    client, accounts = _run(api, "sam", "uli")
    functions = functions_of(scoped("users") + SCOPED["users_change"][:1])
    found = list(FW.check(client, api.url, functions, accounts))
    (raised,) = [f for f in found if f.title == FW.TITLE_RAISES]
    assert (raised.endpoint, raised.param) == ("/users/{id}", "PATCH role")
    assert "role is not among the fields the specification offers" in raised.description
    assert api.changes[-1][1:] == ("PATCH", "uli", {"role": "superadmin"})
    assert api.names() == FIRST


def test_an_address_that_names_the_account_otherwise_is_filled_from_its_entry(api) -> None:
    """``/users/{user_id}/role`` beside ``DELETE /users/{id}``: the account's
    own entry says what stands there. Where what it says is not what the
    target takes (a name, for a target that takes a number), the 404 is not
    read as a refusal, and the function does not count as asked."""
    gives = SCOPED["users_change"][1]
    client, accounts = _run(api, "sam", "uli")
    functions = functions_of(scoped("users") + [{**gives, "path": "/users/{user_id}/role"}])
    (raised,) = [
        f for f in FW.check(client, api.url, functions, accounts) if f.title == FW.TITLE_RAISES
    ]
    assert raised.endpoint == "/users/{user_id}/role"
    assert api.names() == FIRST

    client, accounts = _run(api, "sam", "uli")
    functions = functions_of(scoped("users") + [{**gives, "path": "/users/{username}/role"}])
    found = list(FW.check(client, api.url, functions, accounts))
    assert not [f for f in found if f.title == FW.TITLE_RAISES]
    assert "that may be the wrong identifier and no refusal — not judged" in _said(client)
    assert "/users/{username}/role" not in attacks.asked_by(client, ACCESS)
    assert api.names() == FIRST


def test_a_yes_or_no_shown_as_is_admin_goes_in_the_field_called_admin() -> None:
    """An application that shows ``is_admin`` and takes ``admin`` — and whose
    function that makes one takes neither: the change is sent the field the
    body has, with the fields it requires, as the account shows them."""
    held = FW.Privilege({"is_admin": True}, {"is_admin": False}, FW.OWN_ENTRIES)
    changer = ApiFunction(
        method="PATCH",
        path="/admin/users/{username}",
        body=(
            BodyField("admin", type="boolean"),
            BodyField("login_name", type="string", required=True),
            BodyField("source_id", type="integer", required=True),
            BodyField("full_name", type="string"),
            BodyField("island", type="boolean"),
        ),
    )
    wanted = FW.asked_for(changer, held)
    assert wanted.values == {"admin": True}
    assert (wanted.offered, wanted.beside, wanted.read_at) == (["admin"], [], {"admin": "is_admin"})
    subject = FW.Made("x1", Account("primary", 100), {"username": "riftscopex1"}, None)
    subject.entry = {
        "login_name": "riftscopex1",
        "source_id": 0,
        "full_name": "A",
        "is_admin": False,
    }
    assert FW._change_body(changer, subject, wanted) == {
        "admin": True,
        "login_name": "riftscopex1",
        "source_id": 0,
    }
    assert FW._shown(subject.entry, wanted) == {"admin": False}
    # A maker with no such field is sent the value beside its body, as before.
    maker = ApiFunction(method="POST", path="/admin/users", body=(BodyField("username"),))
    assert FW.asked_for(maker, held).beside == ["is_admin"]


def test_where_no_entry_says_what_is_high_the_function_that_changes_does(api) -> None:
    """Accounts with no user name the list could be read by, and a function
    that makes one which takes no role: what is high is the highest choice of
    the function that gives a role — a finding at Medium confidence, as it
    rests on the specification."""
    entries = [dict(e) for e in scoped("users")]
    entries[0]["bodies"] = {"POST": ACCOUNT_BODY[:3]}
    client, accounts = _run(api, "sam", "uli", named=False)
    functions = functions_of(entries + SCOPED["users_change"][1:])
    found = list(FW.check(client, api.url, functions, accounts))
    (raised,) = [f for f in found if f.title == FW.TITLE_RAISES]
    assert (raised.endpoint, raised.confidence) == ("/users/{id}/role", Confidence.MEDIUM)
    assert api.changes[-1][1:] == ("PUT", "uli", {"role": "superadmin"})
    assert api.names() == FIRST


def test_a_yes_or_no_named_for_the_password_is_not_sent_one() -> None:
    """``must_change_password`` is a yes or no: a target refuses a body that
    puts the password there, and nothing of it would be asked."""
    maker = ApiFunction(
        method="POST",
        path="/admin/users",
        body=(
            BodyField("username", required=True),
            BodyField("password"),
            # As the catalog holds it: marked a secret for its name.
            BodyField("must_change_password", type="boolean", secret=True),
        ),
    )
    body = FW._body(maker, "ab12", "Rs!9secret", FW.Asked())
    assert body["password"] == "Rs!9secret" and body["must_change_password"] is True
    lean = FW._body(maker, "ab12", "Rs!9secret", FW.Asked(), lean=True)
    assert lean == {"username": "riftscopeab12", "password": "Rs!9secret"}


def test_the_twin_that_checks_who_gives_a_role_holds(api) -> None:
    client, accounts = _run(api, "sam", "ada", "uli")
    assert _check(api, client, accounts, "staff", "staff_change") == []
    said = _said(client)
    for at in ("PUT /staff/{id}/role", "PATCH /staff/{id}"):
        assert f"{at}: refused for 'uli' (HTTP 403)" in said
        assert f"{at}: refused for 'ada' (HTTP 403)" in said
    # Both functions, each as both lower accounts, for the one account made low.
    assert [(c[1], c[2]) for c in api.changes] == [
        ("PUT", "uli"),
        ("PUT", "ada"),
        ("PATCH", "uli"),
        ("PATCH", "ada"),
    ]
    assert api.names() == FIRST
    assert "/staff/{id}/role" in attacks.asked_by(client, ACCESS)


def test_which_functions_change_one() -> None:
    body = (BodyField("role"),)
    assert FW.changer_of(ApiFunction("PATCH", "/users/{id}", body=body)) == ("/users", "id")
    assert FW.changer_of(ApiFunction("PUT", "/users/{id}/role", body=body)) == ("/users", "id")
    assert FW.changer_of(ApiFunction("POST", "/users/{uid}/hak-akses", body=body)) == (
        "/users",
        "uid",
    )
    assert FW.changer_of(ApiFunction("POST", "/user/ubah/{id}", body=body)) == ("/user", "id")
    assert FW.changer_of(ApiFunction("POST", "/users/{id}", body=body)) is None
    assert FW.changer_of(ApiFunction("PUT", "/users/{id}/avatar", body=body)) is None
    assert FW.changer_of(ApiFunction("PATCH", "/users/{id}")) is None  # no stated body
    assert FW.changer_of(ApiFunction("PUT", "/orgs/{org}/users/{id}", body=body)) is None
    assert FW.collection_of("PUT", "/users/{id}/role") == "/users"
    units = FW.planned(functions_of(scoped("users", "users_change", "articles")))
    by = {u.collection: [f"{c.method} {c.path}" for c, _hole in u.changers] for u in units}
    assert by == {"/users": ["PUT /users/{id}/role", "PATCH /users/{id}"], "/articles": []}
    ranked = [("primary", 100, True), ("ada", 50, False), ("uli", 10, False)]
    note = FW.plan_note(units, ranked, "")
    assert "an account's role raised by PUT /users/{id}/role, PATCH /users/{id}" in note
    assert "'primary' makes one more with a low role" in note
    assert "up to 4 a collection" in note


# ── A rule of the design on a function that makes ────────────────────────────

RULE = {
    "id": "r-7",
    "number": 7,
    "kind": "permission",
    "rule": "only",
    "role": "Superadmin",
    "account": "primary",
    "functions": [{"method": "POST", "path": "/notes"}],
    "quote": "Only a superadmin writes a note.",
    "section": "Notes",
}


def test_a_design_rule_on_a_function_that_makes_is_asked(api) -> None:
    """A function nothing in the catalog marks, and a person's rule that says
    who alone may call it: the account of that role makes one, those ranked
    below it are sent, and the rule's ledger says what came of it."""
    client, accounts = _run(api, "sam", "uli")
    verdicts = {"r-7": {"verdict": "not_tested", "why": "its function writes"}}
    functions = functions_of(scoped("notes"))
    (broken,) = FW.check(client, api.url, functions, accounts, rules=[RULE], verdicts=verdicts)
    assert (broken.title, broken.confidence) == (FW.TITLE_MARKED, Confidence.HIGH)
    assert 'Design rule 7: "Only a superadmin writes a note." (Notes)' in broken.description
    assert broken.evidence.startswith("Design rule 7")
    assert (verdicts["r-7"]["verdict"], verdicts["r-7"]["where"]) == ("broken", "POST /notes")
    assert api.snapshot()["notes"] == {}
    note = FW.plan_note(
        FW.planned(functions, [RULE]), [("primary", 100, True), ("uli", 10, False)], ""
    )
    assert "POST /notes — removed by DELETE /notes/{id}, for 'Superadmin' by design rule 7" in note
    # Without the rule it is nobody's to send.
    assert FW.planned(functions) == []


def test_a_design_rule_that_holds_and_one_nobody_can_ask(api) -> None:
    held = {**RULE, "id": "r-8", "number": 8, "functions": [{"method": "POST", "path": "/staff"}]}
    client, accounts = _run(api, "sam", "uli")
    verdicts: dict = {}
    functions = functions_of(scoped("staff"))
    assert (
        list(FW.check(client, api.url, functions, accounts, rules=[held], verdicts=verdicts)) == []
    )
    assert verdicts["r-8"]["verdict"] == "held" and "refused for 'uli'" in verdicts["r-8"]["why"]
    # The rule's account is not among the run's: said, and nothing is sent.
    absent = {**RULE, "account": "ada"}
    client, accounts = _run(api, "sam", "uli")
    verdicts = {}
    sent_before = len(api.bodies)
    functions = functions_of(scoped("notes"))
    assert (
        list(FW.check(client, api.url, functions, accounts, rules=[absent], verdicts=verdicts))
        == []
    )
    assert verdicts["r-7"]["verdict"] == "not_tested"
    assert "the account of Superadmin carries no session" in verdicts["r-7"]["why"]
    assert len(api.bodies) == sent_before
    # A rule that says who may not: that account is the one sent as.
    deny = {**RULE, "rule": "deny", "role": "User", "account": "uli"}
    client, accounts = _run(api, "sam", "ada", "uli")
    verdicts = {}
    (broken,) = FW.check(client, api.url, functions, accounts, rules=[deny], verdicts=verdicts)
    assert "so did 'uli'" in broken.description and verdicts["r-7"]["verdict"] == "broken"
    assert not [r for r in api.received if r[:2] == ("POST", "/notes") and r[2] == "ada"]


# ── What is not sent ─────────────────────────────────────────────────────────


def test_a_body_refused_for_a_field_nobody_has_to_send_is_sent_without_it(api) -> None:
    """The specification offers ``visibility``, and the target refuses the
    made-up text a scan puts there: the control is sent once more with what
    is required and the account's name, address and password, and the
    weakness is found as before — not left unasked."""
    entries = [dict(e) for e in scoped("users")]
    entries[0]["bodies"] = {"POST": [*ACCOUNT_BODY, VISIBILITY]}
    client, accounts = _run(api, "sam", "uli")
    found = list(FW.check(client, api.url, functions_of(entries), accounts))
    assert {f.title for f in found} == {FW.TITLE_ESCALATES, FW.TITLE_REMOVES}
    assert "a body with every field of its specification was refused from 'primary'" in _said(
        client
    )
    refused = [b for kind, b in api.bodies if "visibility" in b]
    assert len(refused) == 2  # with the top's role, and plain
    assert api.names() == FIRST
    assert "/users" in attacks.asked_by(client, ACCESS)


def test_without_both_keys_nothing_is_made(api) -> None:
    client, accounts = _run(api, "sam", "uli", destructive=False)
    assert _check(api, client, accounts, "users", "pengguna") == []
    assert [r for r in api.received if r[0] != "GET" and r[1] != "/login"] == []
    # A GET that removes is not sent either: only the lists were read.
    assert not [r for r in api.received if "/hapus/" in r[1]]
    assert api.bodies == [] and api.names() == FIRST
    said = _said(client)
    assert "POST /users: was not sent as 'primary': the scan's own client refused it" in said
    assert "look for" not in said  # what was never sent made nothing


def test_one_account_or_accounts_of_one_rank_send_nothing(api) -> None:
    client, accounts = _run(api, "sam")
    assert _check(api, client, accounts, "users") == []
    assert "the target has one account with a session" in _said(client)
    client, accounts = _run(api, "sam", "ada", ranks={"ada": 100})
    assert _check(api, client, accounts, "users") == []
    assert "no account ranks below another" in _said(client)
    assert api.bodies == [] and not api.sent("DELETE")


def test_a_collection_that_could_not_be_removed_or_read_back_is_not_sent(api) -> None:
    maker = functions_of(scoped("users"))[1]
    assert (maker.method, maker.path) == ("POST", "/users")
    listed = ApiFunction("GET", "/users")
    removing = ApiFunction("DELETE", "/users/{id}")
    found = FW.survey([listed, maker])
    assert found.units == [] and "no approved function removes" in found.left[0]
    found = FW.survey([maker, removing])
    assert found.units == [] and "no approved function reads back" in found.left[0]
    (unit,) = FW.survey([listed, maker, removing]).units
    assert (unit.collection, unit.accounts, unit.placeholder) == ("/users", True, "id")


# ── What could not be removed ────────────────────────────────────────────────


def test_what_could_not_be_removed_is_said_in_capitals() -> None:
    with serving(Api(removal_broken=True)) as api:
        client, accounts = _run(api, "sam", "uli")
        (escalates,) = _check(api, client, accounts, "users")
        assert escalates.title == FW.TITLE_ESCALATES
        assert "COULD NOT BE REMOVED AND STAYS ON THE TARGET WITH role = 'superadmin'" in (
            escalates.description
        )
        made = [n for n in api.names() if n not in FIRST]
        assert len(made) == 2 and all(n.startswith("riftscope") for n in made)
        said = _said(client)
        assert "2 OBJECT(S) MADE AT POST /users STAY ON THE TARGET (removing them failed)" in said
        for name in made:
            assert name in said and name in escalates.description + said


@pytest.mark.parametrize("failing", ["sam", "uli"])
def test_what_a_server_error_made_is_found_and_removed(failing: str) -> None:
    """A POST that makes the account and answers 500 (a welcome mail that
    could not be sent) is looked for all the same, removed, and not judged —
    nor sent again, which would make a second. As the control, nothing is
    sent as a lower account."""
    with serving(Api(fails_after_making={failing})) as api:
        client, accounts = _run(api, "sam", "uli")
        found = _check(api, client, accounts, "users")
        said = _said(client)
        assert api.names() == FIRST  # what the 500 made was removed again
        assert not any(f.title == FW.TITLE_ESCALATES for f in found)
        if failing == "sam":
            assert (
                "POST /users: answered 'primary' with HTTP 500 — not sent as a lower account"
                in (said)
            )
            assert [r[2] for r in api.received if r[:2] == ("POST", "/users")] == ["sam"]
        else:
            assert (
                "POST /users: answered 'uli' with HTTP 500, and what it sent was found all the "
                "same as 'primary' (it is removed) — not judged"
            ) in said
            assert [r[2] for r in api.received if r[:2] == ("POST", "/users")] == ["sam", "uli"]


def test_a_run_stopped_before_it_reads_back_names_what_it_made(api, monkeypatch) -> None:
    """The allowance spent, or the run halted, between the POST that made an
    account and the read that finds it: the account is named in capitals, to
    be removed by a person."""
    from app.scanning.transport import RequestBudgetExhausted

    def stopped(*_args, **_kwargs) -> None:
        raise RequestBudgetExhausted(1)

    monkeypatch.setattr(FW, "_find", stopped)
    client, accounts = _run(api, "sam", "uli")
    with pytest.raises(RequestBudgetExhausted):
        _check(api, client, accounts, "users")
    (made,) = [n for n in api.names() if n not in FIRST]
    assert (
        "POST /users WAS SENT AND THE RUN STOPPED BEFORE IT COULD FIND WHAT IT MADE: "
        f"look for {made} and remove it"
    ) in _said(client)


# ── Bounds ───────────────────────────────────────────────────────────────────


def test_a_run_sends_four_collections_and_what_each_may_take(api) -> None:
    functions = functions_of(scoped("users", "staff", "members", "pengguna", "articles"))
    planned = FW.planned(functions)
    # Collections of accounts first.
    assert [u.collection for u in planned] == ["/members", "/pengguna", "/staff", "/users"]
    assert FW.request_bound(functions) == 4 * FW.REQUESTS_PER_COLLECTION
    bound = api_attacks.RUN_BOUND[ACCESS]
    assert bound >= api_attacks.MAX_ROLE_COLLECTIONS * api_attacks.ROLE_REQUESTS
    client, accounts = _run(api, "sam", "ada", "uli")
    sent_before = len(api.received)
    found = list(FW.check(client, api.url, functions, accounts))
    assert {f.endpoint for f in found} >= {"/users", "/pengguna/tambah"}
    assert "1 collection(s) were not sent as a lower account: one run sends 4" in _said(client)
    assert not api.sent("POST", "/articles")
    sent = api.received[sent_before:]
    for prefix in ("/members", "/pengguna", "/staff", "/users"):
        mine = [r for r in sent if r[1].startswith(prefix)]
        assert 0 < len(mine) <= FW.REQUESTS_PER_COLLECTION, (prefix, len(mine))
    # Two lower accounts, the lowest first.
    assert [r[2] for r in sent if r[0] == "POST" and r[1] == "/staff"] == ["sam", "uli", "ada"]
    assert api.names() == FIRST


# ── What makes the top account higher ───────────────────────────────────────


@pytest.mark.parametrize(
    ("path", "value", "is_one"),
    [
        ("role", "user", True),
        ("role_id", 3, True),
        ("roles", ("admin",), True),
        ("role.name", "Admin", True),
        ("role_name", "Admin", True),
        ("is_admin", False, True),
        ("is_superuser", True, True),
        ("user_type", "member", True),
        ("level", 2, True),
        ("id_level", 1, True),
        ("level.nama", "Super Admin", True),
        ("hak_akses", "admin", True),
        ("type", "admin", True),
        ("group", "Administrators", True),
        # A type, a group, a grade that does not read as a role.
        ("type", "premium", False),
        ("grade", "B", False),
        ("group_id", 4, False),
        # What names or reaches a person, what identifies, counts or dates.
        ("username", "sam", False),
        ("full_name", "Sam Admin", False),
        ("nama", "Sam", False),
        ("email", "admin@example.test", False),
        ("phone", "555", False),
        ("id", 1, False),
        ("admin_id", 1, False),
        ("password_hash", "x", False),
        ("created_at", "2026-01-01", False),
        ("login_count", 3, False),
    ],
)
def test_which_fields_say_what_an_account_may_do(path, value, is_one) -> None:
    assert FW.is_privilege(path, value) is is_one


def _account(name: str, rank: int) -> Account:
    return Account(name, rank, None, name=name)


def test_the_top_accounts_role_is_read_where_the_accounts_differ() -> None:
    sam, uli = _account("sam", 100), _account("uli", 10)
    maker = ApiFunction(
        "POST",
        "/users",
        body=(
            BodyField("username"),
            BodyField("password", secret=True),
            BodyField("role"),
            BodyField("role_id", type="integer"),
            BodyField("is_admin", type="boolean"),
        ),
    )
    entries = [
        {
            "id": 1,
            "username": "sam",
            "email": "s@x.test",
            "role": {"id": 1, "name": "Superadmin"},
            "is_admin": True,
            "team": "ops",
        },
        {
            "id": 3,
            "username": "uli",
            "email": "u@x.test",
            "role": {"id": 3, "name": "User"},
            "is_admin": False,
            "team": "ops",
        },
    ]
    held = FW.privilege(entries, sam, uli, maker)
    assert held.top == {"role.id": 1, "role.name": "Superadmin", "is_admin": True}
    assert held.lower == {"role.id": 3, "role.name": "User", "is_admin": False}
    assert held.source == FW.OWN_ENTRIES
    asked = FW.asked_for(maker, held)
    # A text field takes the role's name, a number its id, a flag the flag.
    assert asked.values == {"role": "Superadmin", "role_id": 1, "is_admin": True}
    assert asked.read_at == {"role": "role.name", "role_id": "role.id", "is_admin": "is_admin"}
    assert asked.beside == []
    # The plain body asks for what the lower account holds.
    assert asked.plain == {"role": "User", "role_id": 3, "is_admin": False}
    # A role the body does not offer goes beside it, as read.
    plain_maker = ApiFunction("POST", "/users", body=(BodyField("username"),))
    flat = FW.privilege(
        [{"username": "sam", "role": "superadmin"}, {"username": "uli", "role": "user"}],
        sam,
        uli,
        plain_maker,
    )
    beside = FW.asked_for(plain_maker, flat)
    assert (beside.values, beside.beside) == ({"role": "superadmin"}, ["role"])
    # Ranks set the wrong way round: the lower account's role reads higher.
    wrong = FW.privilege(
        [{"username": "sam", "role": "user"}, {"username": "uli", "role": "admin"}],
        sam,
        uli,
        plain_maker,
    )
    assert wrong.top == {}


def test_without_the_accounts_own_entries_the_specifications_choices_are_ranked() -> None:
    sam, uli = _account("sam", 100), _account("uli", 10)
    maker = ApiFunction(
        "POST",
        "/users",
        body=(
            BodyField("username"),
            BodyField("role", enum=("user", "editor", "admin", "superadmin")),
            BodyField("is_staff", type="boolean"),
            BodyField("is_active", type="boolean"),
            BodyField("level", type="integer"),
            BodyField("plan", enum=("free", "pro")),
        ),
    )
    held = FW.privilege([], sam, uli, maker)
    assert held.top == {"role": "superadmin", "is_staff": True}
    assert held.source == "the specification's choices"
    asked = FW.asked_for(maker, held)
    # The plain body: the lowest choice, false, and a level nobody can rank
    # left out (it is not required).
    assert asked.plain == {"role": "user", "is_staff": False}
    assert asked.drop == ["level"] and asked.unplaceable == []
    required = ApiFunction(
        "POST", "/users", body=(BodyField("username"), BodyField("level", "body", "integer", True))
    )
    assert FW.asked_for(required, FW.privilege([], sam, uli, required)).unplaceable == ["level"]


def test_without_the_accounts_own_entries_a_finding_rests_on_the_specification(api) -> None:
    client, accounts = _run(api, "sam", "uli", named=False)
    escalates, _removes = _check(api, client, accounts, "users")
    assert escalates.title == FW.TITLE_ESCALATES
    assert escalates.confidence == Confidence.MEDIUM
    assert "the specification's choices" in escalates.description
    assert api.names() == FIRST


# ── Which functions ──────────────────────────────────────────────────────────


def test_which_functions_make_and_remove_one() -> None:
    body = (BodyField("username"),)
    assert FW.maker_collection(ApiFunction("POST", "/users", body=body)) == "/users"
    assert FW.maker_collection(ApiFunction("POST", "/users/add", body=body)) == "/users"
    assert FW.maker_collection(ApiFunction("POST", "/user/tambah", body=body)) == "/user"
    assert FW.maker_collection(ApiFunction("POST", "/users")) is None  # no stated body
    assert FW.maker_collection(ApiFunction("PUT", "/users", body=body)) is None
    assert FW.maker_collection(ApiFunction("POST", "/users/{id}/roles", body=body)) is None
    assert FW.maker_collection(ApiFunction("POST", "/add", body=body)) is None
    assert FW.remover_of(ApiFunction("DELETE", "/users/{id}")) == ("/users", "id")
    assert FW.remover_of(ApiFunction("POST", "/users/{id}/delete")) == ("/users", "id")
    assert FW.remover_of(ApiFunction("GET", "/user/hapus/{id}")) == ("/user", "id")
    assert FW.remover_of(ApiFunction("DELETE", "/users/destroy/{uid}")) == ("/users", "uid")
    assert FW.remover_of(ApiFunction("GET", "/users/{id}")) is None
    assert FW.remover_of(ApiFunction("DELETE", "/users/{id}/sessions")) is None
    assert FW.remover_of(ApiFunction("DELETE", "/orgs/{org}/users/{id}")) is None
    # What a retest of a finding of these needs: every function of its collection.
    for method, path in (
        ("POST", "/users"),
        ("POST", "/users/add"),
        ("DELETE", "/users/{id}"),
        ("GET", "/users/{id}/delete"),
        ("GET", "/users"),
        ("GET", "/users/{id}"),
    ):
        assert FW.collection_of(method, path) == "/users", (method, path)
    assert FW.collection_of("GET", "/users/{id}/orders") != "/users"


def test_a_method_marked_for_another_role_than_its_path_keeps_its_mark(
    client, make_user, login, make_target, db
) -> None:
    """A Focus scope holds one entry a path. Where the specification says its
    POST is for ``admin`` and its GET for every account, the POST keeps
    ``admin`` and is sent as a function marked for that role; the GET keeps
    the path's own. A plan from before the marks a method were kept reads as
    it did."""
    from sqlalchemy import select

    from app.enums import CatalogFunctionStatus
    from app.models import CatalogFunction
    from app.rbac import Role
    from app.scanning.focus import focus_scope_endpoints
    from tests.roles_api import openapi_document
    from tests.test_specs import _ingest_text

    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    _ingest_text(client, target.id, "roles.openapi.json", openapi_document())
    rows = db.scalars(select(CatalogFunction).where(CatalogFunction.target_id == target.id)).all()
    for row in rows:
        row.status = CatalogFunctionStatus.APPROVED
    db.commit()
    scoped_now = focus_scope_endpoints(db, target, [row.id for row in rows])
    articles = next(e for e in scoped_now if e["path"] == "/articles")
    assert articles["role"] == "authenticated" and articles["roles"] == {"POST": "admin"}
    assert all("roles" not in e for e in scoped_now if e["path"] != "/articles")
    roles = {(f.method, f.path): f.role for f in functions_of(scoped_now)}
    assert roles[("POST", "/articles")] == "admin"
    assert roles[("GET", "/articles")] == "authenticated"
    assert roles[("POST", "/users")] == "authenticated"
    units = {u.collection: u for u in FW.planned(functions_of(scoped_now))}
    assert units["/articles"].role == "admin" and units["/users"].role == ""
    old = [{k: v for k, v in e.items() if k != "roles"} for e in scoped_now]
    assert {f.role for f in functions_of(old) if f.path == "/articles"} == {"authenticated"}
    assert "/articles" not in {u.collection for u in FW.planned(functions_of(old))}


# ── The plan, the advice ─────────────────────────────────────────────────────


def test_a_plan_says_what_is_made_and_what_may_stay() -> None:
    units = FW.planned(functions_of(scoped("users", "pengguna")))
    ranked = [("primary", 100, True), ("ada", 50, False), ("uli", 10, False)]
    note = FW.plan_note(units, ranked, "")
    assert note.startswith("Destructive: 2 collection(s) whose function makes accounts")
    assert "by 'primary' (the highest-ranked)" in note and "then by 'uli', 'ada'" in note
    assert "ACCOUNTS ARE MADE ON THE TARGET" in note
    assert "ONE THAT COULD NOT BE REMOVED STAYS" in note
    assert "POST /users — removed by DELETE /users/{id}" in note
    assert "POST /pengguna/tambah — removed by GET /pengguna/hapus/{id}" in note
    alone = FW.plan_note(units, [("primary", 100, True)], "")
    assert "are not sent as a lower account — this target has one account" in alone
    same = FW.plan_note(units, [("primary", 50, True), ("ada", 50, False)], "")
    assert "no account ranks below another" in same
    unsigned = FW.plan_note(units, ranked, "the scan does not sign in")
    assert "not sent as a lower account — the scan does not sign in" in unsigned
    assert "ACCOUNTS ARE MADE" in api_attacks.EFFECTS[ACCESS]


@pytest.mark.parametrize(
    ("title", "param", "endpoint", "cwe", "sent"),
    [
        (FW.TITLE_ESCALATES, "POST role", "/api/users", "CWE-269", '"role": "<the highest role>"'),
        (FW.TITLE_MARKED, "POST", "/api/articles", "CWE-862", "-X POST"),
        (FW.TITLE_MAKES_ACCOUNTS, "POST", "/api/users", "CWE-862", "-X POST"),
        (FW.TITLE_REMOVES, "DELETE id", "/api/users/{id}", "CWE-862", "-X DELETE"),
        (FW.TITLE_REMOVES_OPEN, "GET id", "/api/user/hapus/{id}", "CWE-306", "/hapus/<id>"),
        (FW.TITLE_RAISES, "PUT role", "/api/users/{id}/role", "CWE-269", "-X PUT"),
    ],
)
def test_each_finding_has_advice_in_both_languages(title, param, endpoint, cwe, sent) -> None:
    finding = {
        "title": title,
        "description": "",
        "severity": "high",
        "cwe": cwe,
        "cve": "",
        "param": param,
        "endpoint": endpoint,
        "evidence": "",
        "remediation": "",
        "references": [],
        "test_class": ACCESS.value,
        "base_url": "https://shop.example.test",
        "target_hostname": "shop.example.test",
    }
    en = mitigation_for(finding, None, "en")
    assert en["source"] == "playbook"
    assert en["title"].startswith("Check the caller's role at ")
    assert sent in en["verify"][0]["run"]
    assert "0xa5-broken-function-level-authorization" in " ".join(en["references"])
    opened = "Authorization" not in en["verify"][0]["run"]
    assert opened is (cwe == "CWE-306")
    ind = mitigation_for(finding, None, "id")
    assert ind["title"].startswith("Periksa peran pemanggil di ")
    assert ind["permanent_fix"] != en["permanent_fix"]
    if "remove" in title.lower():
        assert "restore" in en["short_term"] or "still there" in en["verify"][0]["expect"]


# ── A whole scan, and its retest ─────────────────────────────────────────────


def test_a_scan_finds_it_says_so_in_its_plan_and_a_retest_settles_it(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    """The functions are approved in the catalog, the scan signs in as the
    superadmin and the target has an ordinary account: a Focus scan with both
    keys says in its plan what it makes, finds what the pentest found, and
    leaves the accounts as they were. A retest of the finding is a plan of
    the collection's functions; it finds it again, and — once the function
    checks the caller's role — finds it fixed."""
    from app import retests
    from app.rbac import Role
    from tests.roles_api import openapi_document
    from tests.test_destructive import _destructive_target, _wait
    from tests.test_retest_plans import _finished, _settled

    monkeypatch.setattr(attacks, "DELAY_SECONDS", 1)

    def login_of(api: Api, name: str) -> dict:
        return {
            "kind": "form",
            "login_url": f"{api.url}/login",
            "login_format": "json",
            "username_field": "username",
            "password_field": "password",
            "username": name,
            "secret": PASSWORDS[name],
            "prefetch_login": False,
            "logged_in_url": f"{api.url}/me",
            "logged_in_contains": name,
            "rank": RANK[name],
        }

    with serving() as api:
        target = _destructive_target(db, make_project, api.port, granted=True)
        target.base_url = api.url
        target.hostname = "127.0.0.1"
        db.commit()
        c = login(make_user(Role.LEAD))
        r = c.post(
            f"/api/targets/{target.id}/specs/text",
            json={"filename": "roles.openapi.json", "content": openapi_document()},
        )
        assert r.status_code == 201, r.text
        spec = r.json()
        ids = [f["id"] for f in spec["functions"]]
        assert c.post(f"/api/specs/{spec['id']}/approve", json={}).status_code == 200
        r = c.put(f"/api/targets/{target.id}/auth", json=login_of(api, "sam"))
        assert r.status_code == 200, r.text
        r = c.post(f"/api/targets/{target.id}/identities", json={"label": "uli", "rank": 10})
        assert r.status_code == 201, r.text
        r = c.put(
            f"/api/targets/{target.id}/identities/{r.json()['id']}", json=login_of(api, "uli")
        )
        assert r.status_code == 200, r.text

        body = {
            "profile": "focus",
            "intensity": "active",
            "destructive": True,
            "function_ids": ids,
            "rate_per_second": 50,
        }
        r = c.post(f"/api/targets/{target.id}/scans", json=body)
        assert r.status_code == 201, r.text
        scan = r.json()
        notes = "\n".join(scan["plan"]["notes"])
        assert "are sent as a lower account: by 'primary' (the highest-ranked)" in notes
        assert "ACCOUNTS ARE MADE ON THE TARGET" in notes
        assert "POST /users — removed by DELETE /users/{id}" in notes
        assert "POST /articles — removed by DELETE /articles/{id}, marked for 'admin'" in notes

        assert c.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        done = _wait(c, scan["id"], 180)
        assert done["status"] == "completed", done
        found = c.get(f"/api/scans/{scan['id']}/findings").json()
        where = {(f["title"], f["endpoint"]): f for f in found}
        escalation = where[(FW.TITLE_ESCALATES, "/users")]
        assert escalation["cwe"] == "CWE-269" and escalation["severity"] == "high"
        assert (FW.TITLE_REMOVES, "/users/{id}") in where
        assert (FW.TITLE_MARKED, "/articles") in where
        raised = where[(FW.TITLE_RAISES, "/users/{id}/role")]
        assert raised["cwe"] == "CWE-269" and raised["severity"] == "high"
        # Nothing at the twin that is sound.
        assert not [f for f in found if f["title"] in FW.TITLES and "/staff" in f["endpoint"]]
        # The accounts are as they were.
        assert api.names() == FIRST
        proof = c.get(f"/api/findings/{escalation['id']}/proof").json()["exchanges"]
        assert [p["role"] for p in proof] == ["proof", "compared"]
        for password in _passwords(api):
            assert password not in str(proof)

        # The retest: a plan of the collection's functions, aimed at the finding's.
        r = c.post(f"/api/findings/{escalation['id']}/retest-plan", json={})
        assert r.status_code == 201, r.text
        planned = r.json()
        paths = {e["path"] for e in planned["plan"]["scoped_endpoints"]}
        assert paths == {"/users", "/users/{id}", "/users/{id}/role"}
        assert planned["plan"]["retest_of"]["aim"]["path"] == "/users"
        assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
        assert _finished(c, planned["id"])["status"] == "completed"
        assert _settled(c, db, escalation["id"]).outcome == "still_there"
        assert api.names() == FIRST

        # The role raised: its retest is aimed at the function that gives a
        # role, and makes no account as a lower one.
        r = c.post(f"/api/findings/{raised['id']}/retest-plan", json={})
        assert r.status_code == 201, r.text
        again = r.json()
        assert again["plan"]["retest_of"]["aim"]["path"] == "/users/{id}/role"
        before = len(api.changes)
        assert c.post(f"/api/scans/{again['id']}/approve", json={}).status_code == 200
        assert _finished(c, again["id"])["status"] == "completed"
        assert _settled(c, db, raised["id"]).outcome == "still_there"
        assert len(api.changes) > before
        assert api.names() == FIRST

        api.fixed = True
        r = c.post(f"/api/findings/{raised['id']}/retest-plan", json={})
        assert r.status_code == 201, r.text
        assert c.post(f"/api/scans/{r.json()['id']}/approve", json={}).status_code == 200
        assert _finished(c, r.json()["id"])["status"] == "completed"
        record = _settled(c, db, raised["id"])
        assert record.outcome == "fixed", record.note
        r = c.post(f"/api/findings/{escalation['id']}/retest-plan", json={})
        assert r.status_code == 201, r.text
        assert c.post(f"/api/scans/{r.json()['id']}/approve", json={}).status_code == 200
        assert _finished(c, r.json()["id"])["status"] == "completed"
        record = _settled(c, db, escalation["id"])
        assert record.outcome == "fixed", record.note
        assert api.names() == FIRST
        retests.wait_idle(20)
