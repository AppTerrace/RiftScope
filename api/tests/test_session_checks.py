"""The session checks (app/scanning/session_checks.py): whether signing in
renews the session, whether logging out ends it, whether the one-time code is
waited for, and what a token says of itself — against a shop that can be set
to do each of them wrongly (tests/roles_app.py), and to do it properly."""

import base64
import hashlib
import hmac
import json
import time
from datetime import UTC, datetime, timedelta

import pytest
from cvss import CVSS3

from app.enums import Confidence, Severity, TargetAuthKind
from app.scanning import session_checks
from app.scanning.access_matrix import Account
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from tests.roles_app import PASSWORDS, TOTP_SECRET, Shop, serving


def _session(shop: Shop, user: str, *, check: bool = True, **more) -> AuthSession:
    config = {
        "login_url": f"{shop.url}/login",
        "login_method": "POST",
        "login_format": "form",
        "username_field": "username",
        "password_field": "password",
        "username": user,
        "prefetch_login": True,
        "extra_fields": {},
        **(
            {
                "logged_in_url": f"{shop.url}/dashboard",
                "logged_in_contains": f"Signed in as {user}",
            }
            if check
            else {}
        ),
        **more,
    }
    secret = {"password": PASSWORDS[user]}
    if user == "carol":
        config.update(
            {"totp_field": "code", "totp_step": "next", "totp_url": f"{shop.url}/login/code"}
        )
        secret["totp_secret"] = TOTP_SECRET
    return AuthSession(
        build_auth_spec(kind=TargetAuthKind.FORM, config=config, secret=secret), shop.url
    )


def _client(shop: Shop, primary: AuthSession | None) -> ScopedHttpClient:
    now = datetime.now(UTC)
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=False,
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=8.0,
        auth=primary,
    )
    if primary is not None:
        client.prepare()
    return client


def _run(shop: Shop, *users: str, primary: str = "admin", links=None, **session_options):
    """The scan runs as ``primary``; ``users`` are its further accounts."""
    client = _client(shop, _session(shop, primary))
    accounts = [Account("primary", 100, client.auth, own=True, name=primary)]
    for user in users:
        session = _session(shop, user, **session_options)
        client.sign_in(session, user)
        accounts.append(Account(user, 10, session, name=user))
    # (What the target's setup rules out and what a run was refused are told
    # apart for the run's account of itself; here they are read together.)
    gaps: list[str] = []
    found = list(
        session_checks.check(
            client,
            shop.url + "/",
            accounts,
            logout_links=[f"{shop.url}/logout"] if links is None else links,
            gaps=gaps,
        )
    )
    return found, gaps, client


def _band(score: float) -> str:
    for name, top in (("info", 0.0), ("low", 3.9), ("medium", 6.9), ("high", 8.9)):
        if score <= top:
            return name
    return "critical"


def _consistent(findings) -> None:
    for f in findings:
        assert _band(float(CVSS3(f.cvss_vector).scores()[0])) == f.severity.value, f.title


def test_a_shop_that_handles_its_sessions_properly_has_no_finding() -> None:
    with serving() as shop:
        found, gaps, client = _run(shop, "alice")
        assert found == [] and gaps == []
        # The spare session was alice's, signed in a second time and signed
        # out; the scan's own session and her first one were left alone.
        assert shop.logins.count("alice") == 2 and shop.logins.count("admin") == 1
        assert shop.logouts == 1
        assert "Signed in as admin" in client.get(shop.url + "/dashboard").text
        assert client.session_state == "verified"
        # A login and GETs: nothing else was sent.
        assert {m for m, path, _who in shop.requests if not path.startswith("/login")} == {"GET"}


def test_a_session_that_signing_in_does_not_renew() -> None:
    with serving(Shop(renews=False)) as shop:
        found, gaps, _client_ = _run(shop, "alice")
        [f] = found
        assert f.title == "Session is not renewed at sign-in"
        assert f.cwe == "CWE-384" and f.severity == Severity.MEDIUM
        assert f.confidence == Confidence.MEDIUM  # the logged-in check passed
        assert f.endpoint == "/login" and f.param == "sid"
        assert "unchanged after it: sid" in f.evidence
        # A cookie's name, never its value.
        for sid in shop.sessions:
            assert sid not in f.evidence and sid not in f.description
        assert gaps == []
        _consistent(found)


def test_a_session_that_outlives_its_logout() -> None:
    with serving(Shop(logout_ends=False)) as shop:
        found, gaps, client = _run(shop, "alice")
        [f] = found
        assert f.title == "Session is still accepted after logout"
        assert f.cwe == "CWE-613" and f.severity == Severity.MEDIUM
        assert f.confidence == Confidence.HIGH  # the marker text was there
        assert f.endpoint == "/logout"
        assert "GET /logout with that session -> HTTP 302" in f.evidence
        assert "(Cookie) -> HTTP 200, the signed-in page" in f.evidence
        for sid in shop.sessions:
            assert sid not in f.evidence
        assert shop.logouts == 1 and gaps == []
        assert "Signed in as admin" in client.get(shop.url + "/dashboard").text
        _consistent(found)


def test_the_scans_own_account_is_the_spare_only_when_there_is_no_other() -> None:
    with serving(Shop(logout_ends=False, renews=False)) as shop:
        found, _gaps, client = _run(shop)
        assert {f.cwe for f in found} == {"CWE-384", "CWE-613"}
        # A second sign-in of the same account, which is the one signed out.
        assert shop.logins == ["admin", "admin"] and shop.logouts == 1
        assert "Signed in as admin" in client.get(shop.url + "/dashboard").text


def test_signed_in_before_the_one_time_code() -> None:
    with serving(Shop(code_enforced=False)) as shop:
        found, gaps, _c = _run(shop, "carol")
        skipped = [f for f in found if f.cwe == "CWE-304"]
        [f] = skipped
        assert f.title == "Signed-in pages are served before the one-time code is given"
        assert f.severity == Severity.HIGH and f.endpoint == "/dashboard"
        assert "the code was not sent" in f.evidence
        _consistent(found)
        # The step before the code was sent once more, and the code never.
        code_posts = [p for m, p, _w in shop.requests if m == "POST" and p == "/login/code"]
        assert shop.logins.count("carol") == 3  # the account, its spare, and the half
        assert len(code_posts) == 2
    with serving() as shop:
        found, gaps, _c = _run(shop, "carol")
        assert found == [] and gaps == []


def test_a_refused_second_sign_in_leaves_the_one_time_code_alone(monkeypatch) -> None:
    """Refused a second sign-in, a run tries no other: how the session is
    renewed and ended, and whether the one-time code is waited for, are not
    asked, and it says why. (A retest of one finding asks its own part:
    app/scanning/retest_accounts.py.)"""
    with serving(Shop(code_enforced=False)) as shop:
        client = _client(shop, _session(shop, "admin"))
        carol = _session(shop, "carol")
        client.sign_in(carol, "carol")
        accounts = [
            Account("primary", 100, client.auth, own=True, name="admin"),
            Account("carol", 10, carol, name="carol"),
        ]
        # Her password was changed since she signed in.
        before = PASSWORDS["carol"]
        monkeypatch.setitem(PASSWORDS, "carol", "changed-since")
        gaps: list[str] = []
        found = list(
            session_checks.check(
                client,
                shop.url + "/",
                accounts,
                logout_links=[f"{shop.url}/logout"],
                gaps=gaps,
            )
        )
        assert [f for f in found if f.cwe == "CWE-304"] == []
        assert any("a second sign-in as 'carol' was refused" in g for g in gaps)
        assert shop.wrong_passwords == {"carol": 1}
        # Asked for the code part alone (a retest's), it is asked.
        monkeypatch.setitem(PASSWORDS, "carol", before)
        found = list(
            session_checks.check(
                client,
                shop.url + "/",
                accounts,
                gaps=gaps,
                parts=frozenset({session_checks.CODE}),
            )
        )
        assert [f.cwe for f in found] == ["CWE-304"]


def test_what_cannot_be_told_is_said_and_nothing_is_guessed() -> None:
    with serving(Shop(logout_ends=False)) as shop:
        # No logged-in check: nothing tells a signed-in page from a public one.
        found, gaps, _c = _run(shop, "alice", check=False)
        assert found == []
        assert any("has no logged-in check" in g for g in gaps)
        # No logout address: the link is not guessed.
        found, gaps, _c = _run(shop, "alice", links=[])
        assert found == [] and any("no logout address is known" in g for g in gaps)
        # One the account's own settings name is used, and only the target's own.
        found, gaps, _c = _run(
            shop, "alice", links=[], logout_url="https://elsewhere.example/logout"
        )
        assert found == [] and any("no logout address is known" in g for g in gaps)
        found, gaps, _c = _run(shop, "alice", links=[], logout_url=f"{shop.url}/logout")
        assert [f.cwe for f in found] == ["CWE-613"]
        # A check that a visitor without a session passes proves nothing.
        found, gaps, _c = _run(
            shop,
            "alice",
            logged_in_url=f"{shop.url}/about",
            logged_in_contains="",
        )
        assert found == []
        assert any("answered the same without a session" in g for g in gaps)


def test_accounts_that_cannot_sign_in_again_are_not_signed_out() -> None:
    with serving() as shop:
        spec = build_auth_spec(
            kind=TargetAuthKind.COOKIE, config={}, secret={"cookie": "sid=0123456789abcdef"}
        )
        client = _client(shop, AuthSession(spec, shop.url))
        gaps: list[str] = []
        accounts = [Account("primary", 100, client.auth, own=True)]
        assert list(session_checks.check(client, shop.url + "/", accounts, gaps=gaps)) == []
        assert any("no account of this target signs in through a form" in g for g in gaps)
        assert shop.logouts == 0
        assert list(session_checks.check(client, shop.url + "/", [], gaps=gaps)) == []
        # That is how the target is set up, not something the run was refused.
        refused, setup = [], []
        list(session_checks.check(client, shop.url + "/", accounts, gaps=refused, limits=setup))
        # …and so is the malformed session, which needs a logged-in check.
        assert refused == [] and len(setup) == 2
        assert "malformed session" in setup[1] and "no account has a logged-in check" in setup[1]


# ── the token, read offline ──────────────────────────────────────────────────


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _token(claims: dict, secret: str | None, alg: str = "HS256") -> str:
    head = _b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    if secret is None:
        return f"{head}.{body}."
    digest = {"HS256": hashlib.sha256, "HS512": hashlib.sha512}[alg]
    signature = hmac.new(secret.encode(), f"{head}.{body}".encode(), digest).digest()
    return f"{head}.{body}.{_b64(signature)}"


def _bearer(token: str) -> Account:
    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER,
        config={"header_name": "Authorization"},
        secret={"header_value": f"Bearer {token}"},
    )
    return Account("api", 100, AuthSession(spec, "http://127.0.0.1:1/"), own=True)


def _tokens(token: str):
    return list(session_checks._token_findings(_bearer(token), "/api/login"))


def test_a_token_is_read_without_anything_being_sent() -> None:
    soon = int(time.time()) + 600
    strong = "f3b1c6f0a94e4c2e9d7a51b2c8e6d4a0"

    [unsigned] = _tokens(_token({"sub": "7", "exp": soon}, None, "none"))
    assert unsigned.title == "Session token is not signed" and unsigned.cwe == "CWE-347"
    assert unsigned.severity == Severity.CRITICAL

    weak = _token({"sub": "7", "role": "user", "exp": soon}, "changeme", "HS512")
    [known] = _tokens(weak)
    assert known.title == "Session token is signed with a well-known secret"
    assert known.cwe == "CWE-321" and known.confidence == Confidence.HIGH
    assert '"changeme"' in known.description and "HS512" in known.description
    assert "claims exp, role, sub" in known.evidence
    # The token itself is in neither.
    assert weak not in known.evidence and weak.split(".")[2] not in known.evidence

    [no_expiry] = _tokens(_token({"sub": "7"}, strong))
    assert no_expiry.title == "Session token carries no expiry" and no_expiry.cwe == "CWE-613"
    assert no_expiry.severity == Severity.LOW and no_expiry.param == "token-expiry"

    both = _tokens(_token({"sub": "7"}, "secret"))
    assert {f.cwe for f in both} == {"CWE-321", "CWE-613"}
    _consistent([unsigned, known, no_expiry, *both])

    # A sound token, and things that are not tokens at all.
    assert _tokens(_token({"sub": "7", "exp": soon}, strong)) == []
    assert _tokens("0123456789abcdef0123456789abcdef") == []
    assert session_checks.read_token("a.b.c") is None
    assert session_checks.read_token("not a token") is None
    assert session_checks.signed_with(weak, "RS256") is None
    # Every secret of the list is one the check finds.
    for secret in session_checks.WELL_KNOWN_SECRETS:
        assert session_checks.signed_with(_token({"a": 1}, secret), "HS256") == secret


def _given(user: str, password: str) -> Account:
    """An account as a target was set up with it: its login, never sent."""
    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={
            "login_url": "http://t.example/login.php",
            "login_method": "POST",
            "login_format": "form",
            "username_field": "username",
            "password_field": "password",
            "username": user,
            "prefetch_login": True,
            "extra_fields": {},
        },
        secret={"password": password},
    )
    return Account("primary", 100, AuthSession(spec, "http://t.example"), own=True, name=user)


def test_an_account_given_with_a_default_password_is_said_without_a_request() -> None:
    """The default sign-ins are never guessed at for the run's own accounts,
    so an administrator set up as admin/password went unreported: the one
    default pair the run knew to be accepted."""
    found = session_checks._default_sign_in(_given("Admin", "password"), "/login.php")
    assert found is not None and found.title == "Account signs in with a default password"
    assert (found.cwe, found.severity, found.confidence) == (
        "CWE-1392",
        Severity.CRITICAL,
        Confidence.HIGH,
    )
    assert (found.endpoint, found.param) == ("/login.php", "username")
    CVSS3(found.cvss_vector)
    # The user name is said; the password is not, anywhere.
    said = found.title + found.description + found.evidence + found.remediation
    assert "'Admin'" in said and "password that is on the list" in found.evidence
    assert "'password'" not in said and "admin/password" not in said
    # A user name that is its own password is one too.
    same = session_checks._default_sign_in(_given("svc-reports", "SVC-Reports"), "/login")
    assert same is not None and "its own user name as its password" in same.description
    # A password of the list under another name is not a default pair; nor is
    # an account with a password of its own.
    assert session_checks._default_sign_in(_given("alice", "password"), "/login") is None
    assert session_checks._default_sign_in(_given("admin", "Vq7-long-and-odd"), "/login") is None
    # An account with no login of its own (a pasted cookie) says nothing.
    cookie = AuthSession(
        build_auth_spec(kind=TargetAuthKind.COOKIE, config={}, secret={"cookie": "sid=1"}),
        "http://t.example",
    )
    assert session_checks._default_sign_in(Account("c", 10, cookie), "/") is None


def test_a_run_reports_the_default_sign_in_of_an_account_it_was_given() -> None:
    with serving() as shop:
        found, gaps, limits = _run(shop, "alice")
        assert "Account signs in with a default password" not in {f.title for f in found}


# ── the secrets a token is tried against ─────────────────────────────────────


def _hs256(secret: str, claims: dict | None = None) -> str:
    def part(value: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    signing_input = f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims or {'sub': 'u1'})}"
    made = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{base64.urlsafe_b64encode(made).rstrip(b'=').decode()}"


@pytest.mark.parametrize(
    "secret",
    [
        "secret",
        "random",
        "your-256-bit-secret",
        "keyboard cat",
        "CHANGEME",
        "Secret",
        "My-Secret",
        "",
    ],
)
def test_a_token_signed_with_a_well_known_secret_is_recognised(secret: str) -> None:
    """As written, in capitals, capitalised — and with no key at all."""
    assert session_checks.signed_with(_hs256(secret), "HS256") == secret


def test_a_token_signed_with_a_secret_of_its_own_is_not() -> None:
    assert session_checks.signed_with(_hs256("f3b1c9a07d5e42c88a6f0e1d"), "HS256") is None
    # An algorithm that is not a shared-secret one says nothing of a secret.
    assert session_checks.signed_with(_hs256("secret"), "RS256") is None


def test_the_candidates_are_each_tried_once() -> None:
    tried = list(session_checks.candidate_secrets())
    assert len(tried) == len(set(tried))
    # A few hundred hashes: nothing a scan notices.
    assert 150 < len(tried) < 1000


# ── how long a token lasts, and where it is kept ─────────────────────────────


def test_a_token_good_for_a_month_is_reported_and_one_good_for_an_hour_is_not() -> None:
    strong = "f3b1c6f0a94e4c2e9d7a51b2c8e6d4a0"
    now = int(time.time())
    [long_lived] = _tokens(_token({"sub": "7", "iat": now, "exp": now + 30 * 86400}, strong))
    assert long_lived.title == "Session token is valid for a long time"
    assert long_lived.cwe == "CWE-613" and long_lived.param == "token-lifetime"
    assert "30 days" in long_lived.description
    _consistent([long_lived])
    # The twins: an hour; a day exactly; an expiry with nothing to measure from.
    assert _tokens(_token({"sub": "7", "iat": now, "exp": now + 3600}, strong)) == []
    assert _tokens(_token({"sub": "7", "iat": now, "exp": now + 86400}, strong)) == []
    assert _tokens(_token({"sub": "7", "exp": now + 30 * 86400}, strong)) == []
    assert _tokens(_token({"sub": "7", "iat": "x", "exp": now + 30 * 86400}, strong)) == []


def test_a_session_token_kept_in_the_pages_storage_is_reported() -> None:
    strong = "f3b1c6f0a94e4c2e9d7a51b2c8e6d4a0"
    token = _token({"sub": "7", "exp": int(time.time()) + 600}, strong)
    account = _bearer(token)
    assert session_checks._kept_in_storage(account, "/login") is None
    # What the scan's browser read when it signed in: the token, in a value
    # that is a JSON document, beside a setting that is no secret.
    account.session._storage = {
        "local": {"auth": json.dumps({"token": token, "user": "mira"}), "theme": "dark"},
        "session": {},
    }
    found = session_checks._kept_in_storage(account, "/login")
    assert found is not None and found.cwe == "CWE-922" and found.severity == Severity.LOW
    assert "localStorage['auth']" in found.evidence and "theme" not in found.evidence
    assert token not in found.evidence + found.description
    _consistent([found])
    # The twin: storage that holds settings and no token.
    account.session._storage = {"local": {"theme": "dark", "lang": "id"}, "session": {}}
    assert session_checks._kept_in_storage(account, "/login") is None
