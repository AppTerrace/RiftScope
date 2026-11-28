"""The tests that send wrong sign-ins on purpose (app/scanning/signin_tests.py)
against a shop that can be set to give its user names away and to take any
number of one-time codes (tests/roles_app.py) — and to do neither: what is
found, what is not, what is refused without both keys, what each is bounded
by, and that the account they used signs in afterwards.
"""

from __future__ import annotations

import http.server
import json
import threading
from datetime import UTC, datetime, timedelta

import pytest

from app.enums import Confidence, DestructiveClass, Severity, TargetAuthKind
from app.scanning import attacks, signin_tests
from app.scanning.access_matrix import Account
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.signin_tests import ResetTest
from app.scanning.transport import NonDestructiveViolation, ScopedHttpClient
from tests.roles_app import PASSWORDS, Shop, serving
from tests.test_session_checks import _session

BRUTE = DestructiveClass.BRUTE_FORCE


def _run(shop: Shop, *users: str, primary: str = "admin", destructive: bool = True):
    now = datetime.now(UTC)
    own = _session(shop, primary)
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
    accounts = [Account("primary", 100, own, own=True, name=primary)]
    for user in users:
        session = _session(shop, user)
        client.sign_in(session, user)
        accounts.append(Account(user, 50, session, name=user))
    return client, accounts


def _said(client) -> str:
    return " ".join(attacks.notes_for(client, BRUTE))


# ── User names ───────────────────────────────────────────────────────────────


# A shop that refuses further wrong passwords after a few in a row: sound in
# that, so that a test about something else finds only what it is about.
LIMITED = signin_tests.ENUMERATION_PAIRS + 1


def test_a_sign_in_that_tells_user_names_apart_is_found() -> None:
    with serving(Shop(tells_users=True, limit_after=LIMITED)) as shop:
        client, accounts = _run(shop, "alice")
        before = len(shop.requests)
        found = list(signin_tests.check(client, shop.url, accounts))
        (finding,) = found
        assert finding.title == "Sign-in tells an existing user name from one that does not exist"
        assert (finding.cwe, finding.severity, finding.confidence) == (
            "CWE-204",
            Severity.MEDIUM,
            Confidence.HIGH,
        )
        assert (finding.endpoint, finding.param) == ("/login", "username")
        # The application's own words, with the names that were sent taken out.
        assert "No account is called <name>" in finding.evidence
        assert "Wrong password for <name>" in finding.evidence
        assert "alice" not in finding.evidence.replace("'alice'", "")
        # The further account was the one asked about, not the scan's own…
        assert set(shop.wrong_passwords) == {"alice"}
        # …and it was signed in once afterwards, properly — and once more
        # after the wrong passwords in a row, which this shop put an end to.
        assert shop.logins.count("alice") == 3
        posts = [r for r in shop.requests[before:] if r[0] == "POST" and r[1] == "/login"]
        assert len(posts) == 2 * signin_tests.ENUMERATION_PAIRS + 1 + (LIMITED + 1) + 1
        assert "NO LONGER SIGNS IN" not in _said(client)
        assert f"began to answer differently after {LIMITED + 1} wrong" in _said(client)


def test_nothing_is_found_where_every_failure_is_answered_alike() -> None:
    with serving(Shop(limit_after=LIMITED)) as shop:
        client, accounts = _run(shop, "alice")
        assert list(signin_tests.check(client, shop.url, accounts)) == []
        assert set(shop.wrong_passwords) == {"alice"}


# ── Wrong passwords in a row ─────────────────────────────────────────────────


def test_a_sign_in_that_never_limits_wrong_passwords_is_found() -> None:
    with serving(Shop()) as shop:
        client, accounts = _run(shop, "alice", "bob")
        before = len(shop.requests)
        (finding,) = list(signin_tests.check(client, shop.url, accounts))
        assert finding.title == "Sign-in does not limit wrong passwords for one account"
        assert (finding.cwe, finding.severity, finding.confidence) == (
            "CWE-307",
            Severity.MEDIUM,
            Confidence.MEDIUM,
        )
        assert (finding.endpoint, finding.param) == ("/login", "username")
        assert finding.test_class == "brute_force"
        assert f"{signin_tests.PASSWORD_TRIES} wrong passwords for the account 'alice'" in (
            finding.evidence
        )
        assert "signed in" in finding.evidence and PASSWORDS["alice"] not in finding.evidence
        # One further account was sent them — not the other, and never the scan's own.
        assert shop.wrong_passwords == {
            "alice": signin_tests.ENUMERATION_PAIRS + signin_tests.PASSWORD_TRIES
        }
        # It was signed in properly after each of the two tests.
        assert shop.logins.count("alice") == 3 and shop.logins.count("admin") == 1
        assert client.request_count - before <= signin_tests.REQUEST_BOUND + before
        assert "NO LONGER SIGNS IN" not in _said(client)


def test_a_sign_in_that_begins_to_refuse_has_a_limit_and_is_not_a_finding() -> None:
    with serving(Shop(limit_after=6)) as shop:
        client, accounts = _run(shop, "alice")
        assert list(signin_tests.check(client, shop.url, accounts)) == []
        # It stopped at the first answer that differed, and said what it saw.
        assert shop.wrong_passwords["alice"] == signin_tests.ENUMERATION_PAIRS + 7
        said = _said(client)
        assert "began to answer differently after 7 wrong password(s) for 'alice'" in said
        assert "it limits them" in said and "NO LONGER SIGNS IN" not in said


@pytest.mark.parametrize("silent", [False, True])
def test_an_account_the_wrong_passwords_in_a_row_locked_is_said_in_capitals(silent: bool) -> None:
    """A lock is a limit, and no finding. That the account is now locked is
    the run's doing, and it says so: it cannot unlock it."""
    lock = signin_tests.ENUMERATION_PAIRS + 5
    with serving(Shop(lock_after=lock, lock_silent=silent)) as shop:
        client, accounts = _run(shop, "alice")
        assert list(signin_tests.check(client, shop.url, accounts)) == []
        said = _said(client)
        assert "NO LONGER SIGNS IN" in said and "'alice'" in said
        assert "cannot unlock it" in said.lower()
        if silent:  # every wrong password was answered alike: all ten were sent
            assert f"AFTER {signin_tests.PASSWORD_TRIES} WRONG PASSWORDS" in said
        else:
            assert "began to answer differently" in said


def test_with_no_further_account_no_wrong_passwords_in_a_row_are_sent() -> None:
    """The scan's own account is the one the run needs: it is asked about for
    user names, and spared the rest."""
    with serving(Shop()) as shop:
        client, accounts = _run(shop)
        assert list(signin_tests.check(client, shop.url, accounts)) == []
        assert shop.wrong_passwords == {"admin": signin_tests.ENUMERATION_PAIRS}
        assert "the scan's own is not sent wrong passwords in a row" in _said(client)


def test_with_no_further_account_the_scans_own_is_asked_about() -> None:
    with serving(Shop(tells_users=True)) as shop:
        client, accounts = _run(shop)
        (finding,) = list(signin_tests.check(client, shop.url, accounts))
        assert "'primary'" in finding.evidence
        assert shop.wrong_passwords == {"admin": signin_tests.ENUMERATION_PAIRS}


def test_an_account_the_wrong_passwords_locked_is_said_in_capitals() -> None:
    with serving(Shop(tells_users=True, lock_after=2)) as shop:
        client, accounts = _run(shop, "alice")
        found = list(signin_tests.check(client, shop.url, accounts))
        # Locked on the way: the answers for the account were not alike, so
        # nothing is concluded about user names — but the lock is said.
        assert found == [] or "NO LONGER SIGNS IN" in found[0].description
        assert "NO LONGER SIGNS IN" in _said(client) and "'alice'" in _said(client)


def test_without_both_keys_no_wrong_sign_in_is_sent() -> None:
    """A sign-in is a POST of the login: the login's own requests are allowed
    without the destructive key, so the class's gate is what holds these —
    and the runner runs the class only with both keys. Here: the class is
    simply not run, and nothing of it is sent."""
    with serving(Shop(tells_users=True)) as shop:
        client, _accounts = _run(shop, "alice", destructive=False)
        assert shop.wrong_passwords == {}
        with pytest.raises(NonDestructiveViolation):
            client.request("POST", f"{shop.url}/login", body=b"username=x&password=y")


def test_enumeration_is_bounded() -> None:
    with serving(Shop(tells_users=True)) as shop:
        client, accounts = _run(shop, "alice", "carol")
        before = client.request_count
        list(signin_tests.check(client, shop.url, accounts))
        assert client.request_count - before <= signin_tests.REQUEST_BOUND


# ── One-time codes ───────────────────────────────────────────────────────────


def test_a_code_step_without_a_limit_is_found() -> None:
    with serving(Shop()) as shop:
        client, accounts = _run(shop, "carol")
        found = [f for f in signin_tests.check(client, shop.url, accounts) if "code" in f.title]
        (finding,) = found
        assert finding.title == "One-time code can be tried again without limit"
        assert (finding.cwe, finding.endpoint, finding.param) == ("CWE-307", "/login/code", "code")
        assert shop.wrong_codes == signin_tests.WRONG_CODES
        # No code that was sent is in what is written of it.
        assert not any(ch.isdigit() for ch in finding.evidence.replace("10", ""))


def test_a_code_step_that_ends_the_login_after_a_few_has_a_limit() -> None:
    with serving(Shop(code_attempts=3)) as shop:
        client, accounts = _run(shop, "carol")
        found = [f for f in signin_tests.check(client, shop.url, accounts) if "code" in f.title]
        assert found == []
        assert shop.wrong_codes == 3  # and no more were sent once it stopped
        assert "stopped taking codes after 3" in _said(client)


def test_a_wrong_code_that_is_taken_is_its_own_finding() -> None:
    with serving(Shop(code_checked=False)) as shop:
        client, accounts = _run(shop, "carol")
        found = [f for f in signin_tests.check(client, shop.url, accounts) if "code" in f.title]
        (finding,) = found
        assert finding.title == "One-time code is not checked"
        assert finding.severity == Severity.CRITICAL
        # The first made-up code was taken, and no other was sent.
        posts = [r for r in shop.requests if r[0] == "POST" and r[1] == "/login/code"]
        # carol's sign-in as an account of the run, the proper sign-in after
        # the wrong passwords and the one after those sent in a row, and the
        # one made-up code.
        assert len(posts) == 4


def test_wrong_codes_are_never_the_right_one() -> None:
    from app.scanning import totp

    secret = "JBSWY3DPEHPK3PXP"
    codes = signin_tests._wrong_codes(secret, 6, 10)
    assert len(set(codes)) == 10 and all(len(c) == 6 and c.isdigit() for c in codes)
    assert totp.code(secret) not in codes


# ── Password reset ───────────────────────────────────────────────────────────


class _Reset:
    """A reset form that says whether the account exists, or does not."""

    def __init__(self, tells: bool, as_json: bool = False) -> None:
        self.tells, self.as_json = tells, as_json
        self.asked: list[str] = []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def _send(self, text: str, kind: str = "text/html") -> None:
                data = text.encode()
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                self._send(
                    '<form action="/reset" method="post"><input type="hidden" name="csrf" '
                    'value="0123456789abcdef0123"><input name="email"><input type="submit"></form>'
                )

            def do_POST(self) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                if owner.as_json:
                    name = json.loads(raw).get("email", "")
                else:
                    from urllib.parse import parse_qs

                    form = parse_qs(raw)
                    assert form.get("csrf") == ["0123456789abcdef0123"]
                    name = form.get("email", [""])[0]
                owner.asked.append(name)
                known = name == "owner@example.test"
                said = (
                    ("A reset link was sent." if known else "No such account.")
                    if owner.tells
                    else "If that account exists, a mail was sent."
                )
                if owner.as_json:
                    self._send(json.dumps({"message": said}), "application/json")
                else:
                    self._send(f"<p>{said}</p>")

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def _plain_client(destructive: bool = True) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=destructive,
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=8.0,
    )


@pytest.mark.parametrize("as_json", [False, True])
def test_a_reset_that_tells_accounts_apart_is_found_with_one_mail(as_json: bool) -> None:
    site = _Reset(tells=True, as_json=as_json)
    try:
        client = _plain_client()
        test = ResetTest("/reset", "email", "owner@example.test", as_json=as_json)
        (finding,) = list(signin_tests.check(client, site.url, [], reset=test))
        assert finding.title.startswith("Password reset tells an existing account")
        assert (finding.cwe, finding.endpoint, finding.param) == ("CWE-204", "/reset", "email")
        assert "No such account" in finding.evidence and "reset link was sent" in finding.evidence
        # Once for a name nobody has, once for the account that was named.
        assert len(site.asked) == 2 and site.asked[1] == "owner@example.test"
        assert site.asked[0].endswith("@example.invalid")
        assert "one mail was asked for" in " ".join(attacks.notes_for(client, BRUTE))
        assert [p.role for p in finding.proof] == ["proof", "compared"]
    finally:
        site.server.shutdown()


def test_a_reset_that_answers_alike_is_not_a_finding() -> None:
    site = _Reset(tells=False)
    try:
        test = ResetTest("/reset", "email", "owner@example.test")
        assert list(signin_tests.check(_plain_client(), site.url, [], reset=test)) == []
        assert len(site.asked) == 2
    finally:
        site.server.shutdown()


def test_without_the_destructive_key_the_reset_form_is_not_sent() -> None:
    site = _Reset(tells=True)
    try:
        client = _plain_client(destructive=False)
        test = ResetTest("/reset", "email", "owner@example.test")
        assert list(signin_tests.check(client, site.url, [], reset=test)) == []
        assert site.asked == []
    finally:
        site.server.shutdown()


def test_a_header_login_is_not_a_sign_in_to_test() -> None:
    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER,
        config={"header_name": "Authorization"},
        secret={"header_value": "Bearer abcdefgh12345678"},
    )
    account = Account("primary", 100, AuthSession(spec, "http://127.0.0.1"), own=True, name="x")
    client = _plain_client()
    assert list(signin_tests.check(client, "http://127.0.0.1:9", [account])) == []
    assert "no account of the target signs in with a form" in " ".join(
        attacks.notes_for(client, BRUTE)
    )
    assert PASSWORDS  # the fixture's accounts are what the other tests sign in as


# ── A whole scan ─────────────────────────────────────────────────────────────


def test_the_class_bound_is_the_tests_own() -> None:
    assert signin_tests.REQUEST_BOUND == attacks.SIGN_IN_TEST_REQUESTS


def test_a_reset_test_is_all_of_it_or_none() -> None:
    from pydantic import ValidationError

    from app.scanning import target_settings
    from app.scanning.target_settings import TargetScanSettings

    assert signin_tests.reset_of(TargetScanSettings()) is None
    whole = TargetScanSettings(
        reset_url=" /forgot ", reset_field="account", reset_account="alice", reset_json=True
    )
    assert signin_tests.reset_of(whole) == ResetTest("/forgot", "account", "alice", True)
    for half in (
        {"reset_url": "/forgot"},
        {"reset_url": "/forgot", "reset_field": "account"},
        {"reset_account": "alice"},
        {"reset_json": True},
        {"reset_url": "https://elsewhere.example/forgot", "reset_field": "a", "reset_account": "b"},
        {"reset_url": "//elsewhere.example/forgot", "reset_field": "a", "reset_account": "b"},
    ):
        with pytest.raises(ValidationError):
            TargetScanSettings(**half)
    # Half of one, stored by an earlier version, is none — not a target no
    # scan can be planned for.
    assert target_settings.parse({"reset_url": "/forgot", "excluded_paths": ["/x/"]}) == (
        TargetScanSettings(excluded_paths=("/x/",))
    )


def test_a_scan_with_both_keys_tests_the_sign_in_and_says_so_first(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    """A target that signs in with a form, with a further account and a reset
    form named in its settings: the plan says which account is sent wrong
    passwords and that one mail is sent, the scan finds what the sign-in and
    the reset give away, and both accounts sign in afterwards."""
    from app.models import Finding
    from app.rbac import Role
    from tests.test_target_identities import _account, _finished, _login, _target

    monkeypatch.setattr(attacks, "DELAY_SECONDS", 1)
    with serving(Shop(tells_users=True, reset_tells=True)) as shop:
        target = _target(db, make_project, shop.port)
        project = target.project
        project.allow_destructive = True
        project.destructive_authorized_at = datetime.now(UTC)
        db.commit()
        c = login(make_user(Role.ADMIN))
        assert (
            c.put(f"/api/targets/{target.id}/auth", json=_login(shop, "admin")).status_code == 200
        )
        _account(c, target, shop, "alice")
        body = {"checks": ["security_headers"], "destructive": True, "rate_per_second": 50}

        # Without a reset test in the target's settings, none is planned.
        plan = c.post(f"/api/targets/{target.id}/scans", json=body).json()["plan"]
        notes = "\n".join(plan["notes"])
        assert "3 wrong passwords for a user name that does not exist" in notes
        assert "3 for the account 'alice'" in notes
        assert "The account 'alice' is then sent 10 more wrong passwords in a row" in notes
        if "active_sql_injection" in plan["destructive_classes"]:
            assert "SQL syntax (a quote, two quotes, a pause)" in notes
            assert "could be true or sign anyone in" in notes
        assert "THE RUN CANNOT UNLOCK IT" in notes
        assert "No password-reset form is sent" in notes
        assert plan["accounts"] == [
            {"label": "primary", "rank": 100},
            {"label": "alice", "rank": 10},
        ]

        r = c.put(
            f"/api/targets/{target.id}/scan-settings",
            json={"reset_url": "/forgot", "reset_field": "account", "reset_account": "alice"},
        )
        assert r.status_code == 200, r.text
        planned = c.post(f"/api/targets/{target.id}/scans", json=body).json()
        notes = "\n".join(planned["plan"]["notes"])
        assert "The password-reset form at /forgot is sent twice" in notes
        assert "ONE RESET MAIL IS SENT" in notes and "'alice'" in notes
        assert "POST" not in {m for m, _p, _w in shop.requests}  # a plan sends nothing
        before = dict(shop.wrong_passwords)

        assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
        scan = _finished(c, planned["id"])
        assert scan["status"] == "completed", scan

        db.expire_all()
        found = {f.title: f for f in db.query(Finding).filter(Finding.target_id == target.id)}
        told = found["Sign-in tells an existing user name from one that does not exist"]
        assert (told.test_class, told.endpoint, told.cwe) == ("brute_force", "/login", "CWE-204")
        reset = found["Password reset tells an existing account from one that does not exist"]
        assert (reset.test_class, reset.endpoint, reset.param) == (
            "brute_force",
            "/forgot",
            "account",
        )
        # What showed each is kept with it.
        proof = c.get(f"/api/findings/{reset.id}/proof").json()["exchanges"]
        assert [p["role"] for p in proof] == ["proof", "compared"]
        assert c.get(f"/api/findings/{told.id}/proof").json()["exchanges"]
        # Three wrong passwords for alice and then ten in a row, none of the
        # sign-in tests' for the scan's own account; one mail, to the account
        # the settings name.
        assert shop.wrong_passwords.get("alice", 0) - before.get("alice", 0) == 13
        assert "Sign-in does not limit wrong passwords for one account" in found
        assert shop.reset_mails == ["alice"]
        # Both accounts sign in afterwards.
        _run(shop, "alice")  # raises where either is refused
        # What the class said beside its findings is in its coverage.
        said = scan["engines"]["brute_force"]["said"]
        assert "one mail was asked for" in said
        # …and which of its parts sent what they ask, for the coverage
        # catalog: no one-time code step here, so that part did not run.
        parts = scan["engines"]["brute_force"]["subtests"]
        assert parts["wrong_passwords"] == "ran"
        assert parts["lockout"] == "ran"
        assert parts["reset_form"] == "ran"
        assert parts["code_step"].startswith("not_run")
        assert set(parts) == {
            "default_passwords",
            "wrong_passwords",
            "lockout",
            "code_step",
            "reset_form",
        }


# ── SQL injection at the sign-in ─────────────────────────────────────────────

SQL = DestructiveClass.ACTIVE_SQL_INJECTION


def test_a_sign_in_whose_query_a_quote_breaks_is_a_lead() -> None:
    with serving(Shop(sql_login="error")) as shop:
        client, accounts = _run(shop, "alice")
        before = len(shop.requests)
        (finding,) = list(signin_tests.check_sql(client, shop.url, accounts))
        assert finding.title == (
            "Sign-in field 'username' causes a database error (possible SQL injection)"
        )
        assert (finding.cwe, finding.severity, finding.confidence) == (
            "CWE-89",
            Severity.HIGH,
            Confidence.MEDIUM,
        )
        assert (finding.endpoint, finding.param) == ("/login", "username")
        assert finding.test_class == "active_sql_injection"
        assert "syntax error from MySQL" in finding.description
        assert "with two quotes -> HTTP 200, and no such error" in finding.evidence
        # Every one was a sign-in as a user that does not exist: no account of
        # the target was sent a wrong password, and nobody was signed in.
        assert shop.wrong_passwords == {} and shop.logins == ["admin", "alice"]
        posts = [r for r in shop.requests[before:] if r[0] == "POST"]
        assert {path for _m, path, _w in posts} == {"/login"}
        assert client.request_count <= signin_tests.SQL_REQUEST_BOUND + 20


def test_a_pause_the_sign_ins_database_takes_is_proof() -> None:
    """Nothing is shown for a quote; the database waits when it is told to,
    twice, and does not when the pause is zero."""
    with serving(Shop(sql_login="blind")) as shop:
        client, accounts = _run(shop, "alice")
        (finding,) = list(signin_tests.check_sql(client, shop.url, accounts))
        assert finding.title == "SQL injection in the sign-in's field 'username'"
        assert (finding.severity, finding.confidence) == (Severity.CRITICAL, Confidence.HIGH)
        assert "MySQL's syntax" in finding.description and "pause of 0" in finding.evidence
        assert shop.wrong_passwords == {} and shop.logins == ["admin", "alice"]


def test_the_password_is_asked_where_the_user_name_shows_nothing() -> None:
    with serving(Shop(sql_login="error", sql_field="password")) as shop:
        client, accounts = _run(shop, "alice")
        (finding,) = list(signin_tests.check_sql(client, shop.url, accounts))
        assert finding.param == "password"
        # The password that was written into is one nobody has.
        assert PASSWORDS["alice"] not in finding.evidence + finding.description


def test_a_sign_in_that_builds_its_query_from_parameters_shows_nothing() -> None:
    with serving(Shop()) as shop:
        client, accounts = _run(shop, "alice")
        before = client.request_count
        assert list(signin_tests.check_sql(client, shop.url, accounts)) == []
        assert shop.wrong_passwords == {} and shop.logins == ["admin", "alice"]
        assert client.request_count - before <= signin_tests.SQL_REQUEST_BOUND
        assert _said(client) == ""


def test_no_condition_that_could_be_true_is_ever_sent_to_the_sign_in() -> None:
    """Whatever the sign-in does with it: nothing sent could sign anyone in."""
    with serving(Shop(sql_login="blind")) as shop:
        client, accounts = _run(shop, "alice")
        list(signin_tests.check_sql(client, shop.url, accounts))
        sent = [r.url for r in client.records] + [str(r) for r in shop.requests]
        assert not any(" OR " in s.upper().replace("%20", " ").replace("+", " ") for s in sent)
        assert signin_tests.SQL_REQUEST_BOUND == attacks.SIGN_IN_SQL_REQUESTS


def test_a_login_the_scan_does_not_send_itself_is_not_written_into() -> None:
    with serving(Shop(sql_login="error")) as shop:
        client, _accounts = _run(shop)
        header = Account("api", 10, None, name="api")
        assert list(signin_tests.check_sql(client, shop.url, [header])) == []
        assert "was not tested" in " ".join(attacks.notes_for(client, SQL))
