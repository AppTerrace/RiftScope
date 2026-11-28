"""The access matrix (app/scanning/access_matrix.py): what one account, and
nobody, reaches of what another account is shown — against a shop where,
beside each page that checks too little, there is one that checks properly
(tests/roles_app.py). And the scan's one client sending as another account
(``session=``): its scope, its log, and its masking are the same."""

from datetime import UTC, datetime, timedelta

import pytest

from app.enums import Confidence, Severity, TargetAuthKind
from app.scanning import access_matrix
from app.scanning.access_matrix import NOBODY, Account, Asked
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import EgressDenied, NonDestructiveViolation, ScopedHttpClient
from tests.roles_app import ORDERS, PASSWORDS, Shop, serving


def _client(shop: Shop, *, primary: str | None = "admin", max_requests: int = 0):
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
        max_requests=max_requests,
        timeout=8.0,
        auth=_session(shop, primary) if primary else None,
    )
    if primary:
        client.prepare()
    return client


def _session(shop: Shop, user: str) -> AuthSession:
    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={
            "login_url": f"{shop.url}/login",
            "login_method": "POST",
            "login_format": "form",
            "username_field": "username",
            "password_field": "password",
            "username": user,
            "logged_in_url": f"{shop.url}/dashboard",
            "logged_in_contains": f"Signed in as {user}",
            "prefetch_login": True,
            "extra_fields": {},
        },
        secret={"password": PASSWORDS[user]},
    )
    return AuthSession(spec, shop.url)


def _accounts(shop: Shop, client: ScopedHttpClient, *others: tuple[str, int]) -> list[Account]:
    """The scan's own account (admin, rank 100) and ``others``, signed in."""
    accounts = []
    if client.auth is not None:
        accounts.append(Account("primary", 100, client.auth, own=True, name="admin"))
    for user, rank in others:
        session = _session(shop, user)
        client.sign_in(session, user)
        accounts.append(Account(user, rank, session, name=user))
    return accounts


def _by_path(found) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in found:
        out.setdefault(f.endpoint, []).append(f)
    return out


def test_what_a_higher_account_is_shown_is_asked_as_the_lower_ones_and_as_nobody() -> None:
    with serving() as shop:
        client = _client(shop)
        accounts = _accounts(shop, client, ("alice", 10), ("bob", 10))
        asked, gaps = Asked(), []
        found = list(access_matrix.check(client, shop.url + "/", accounts, asked=asked, gaps=gaps))
        by_path = _by_path(found)

        # The administration that checks that somebody is signed in: a customer
        # opens it by its address. Its page names the admin, which makes it the
        # admin's.
        [users] = by_path["/admin/users"]
        assert users.title == "Page of a higher account is served to a lower one"
        assert users.cwe == "CWE-862" and users.severity == Severity.MEDIUM
        assert users.confidence == Confidence.MEDIUM
        assert "as 'primary' -> HTTP 200" in users.evidence
        assert "as 'alice' -> HTTP 200" in users.evidence or "as 'bob'" in users.evidence
        # …and the one that checks who it is produces nothing.
        assert "/admin/reports" not in by_path

        # One customer's order, read by the other; the invoice, which checks
        # its owner, by neither.
        orders = [f for path, fs in by_path.items() if path.startswith("/orders/") for f in fs]
        assert {f.endpoint for f in orders} == {
            f"/orders/{ORDERS['alice']}",
            f"/orders/{ORDERS['bob']}",
        }
        assert all(f.cwe == "CWE-639" and f.severity == Severity.MEDIUM for f in orders)
        assert all(f.title == "Page of one account is served to another" for f in orders)
        assert not any(path.startswith("/invoices/") for path in by_path)

        # The export that asks nobody who they are: served with no session at
        # all, and that — the lowest asker — is what is filed, once a page.
        exports = by_path["/account/export"]
        assert {f.cwe for f in exports} == {"CWE-306"}
        assert all(f.severity == Severity.HIGH for f in exports)
        assert all("as 'nobody' -> HTTP 200" in f.evidence for f in exports)
        # What is somebody's is said by address and status, never by content.
        for f in found:
            assert "Ships to" not in f.evidence and "Exported records" not in f.evidence
            assert PASSWORDS["alice"] not in f.evidence

        # /account answers a visitor without a session with a redirect; the
        # public pages are nobody's.
        assert "/account" not in by_path and "/about" not in by_path
        assert [f.title for f in by_path["/"]] == [access_matrix.OPEN_PAGES_TITLE]
        # A page linked only for the signed-in and meant for everyone: a lead,
        # rated as one, and filed with the others like it as one question.
        assert "/help" not in by_path
        [leads] = [f for f in found if f.title == access_matrix.OPEN_PAGES_TITLE]
        assert (leads.endpoint, leads.param) == ("/", access_matrix.OPEN_PAGES_PARAM)
        assert leads.cwe == "CWE-306" and leads.severity == Severity.LOW
        assert leads.confidence == Confidence.LOW
        assert "A person must confirm" in leads.description
        assert "GET /help" in leads.evidence and "/account/export" not in leads.evidence

        # Everything was a GET, and each was sent as who it was asked as.
        assert {method for method, _path, _who in shop.requests if "/login" not in _path} == {"GET"}
        assert "/admin/users" in shop.asked_as("alice") + shop.asked_as("bob")
        assert "/admin/reports" in shop.asked_as("nobody")
        assert gaps == []
        assert "/admin/users" in asked.pages and "nobody" in asked.pages["/admin/users"]


def test_one_account_alone_is_still_asked_for_as_nobody() -> None:
    with serving() as shop:
        client = _client(shop, primary="alice")
        own = Account("primary", 100, client.auth, own=True, name="alice")
        found = list(access_matrix.check(client, shop.url + "/", [own]))
        by_path = _by_path(found)
        assert set(by_path) == {"/account/export", "/"}
        assert "GET /help" in by_path["/"][0].evidence
        assert by_path["/account/export"][0].confidence == Confidence.MEDIUM
        # No session, nothing to compare: the check asks nothing.
        anonymous = _client(shop, primary=None)
        before = len(shop.requests)
        assert list(access_matrix.check(anonymous, shop.url + "/", [])) == []
        assert list(access_matrix.check(anonymous, shop.url + "/", [NOBODY])) == []
        assert len(shop.requests) == before


def test_a_site_that_answers_every_address_alike_shows_nothing() -> None:
    """A page whose own content an asker is also given at an address that
    does not exist is not that page: it is what the site says to anything."""
    with serving(Shop(catch_all=True)) as shop:
        client = _client(shop, primary="alice")
        own = Account("primary", 100, client.auth, own=True, name="alice")
        asked = Asked()
        found = list(access_matrix.check(client, shop.url + "/", [own], asked=asked))
        # /start is linked for the signed-in and is the home page, as every
        # unknown address is: it has nothing of its own, and is nobody's.
        assert "/start" in shop.asked_as("alice")
        assert asked.shells >= 1 and "/start" not in asked.pages
        # A page with content of its own is still told apart.
        assert {f.endpoint for f in found} == {"/account/export", "/"}
        assert "GET /help" in found[-1].evidence


def test_a_user_name_that_is_a_word_does_not_make_a_page_somebodys() -> None:
    """An account called "admin" was taken to own every page whose text said
    "admin": a README, an About page — each then rated as a serious leak."""
    from collections import Counter

    from app.scanning.access_matrix import _confidence, _names_its_owner, _Seen

    readme = Counter(["Sign in with admin and password.", "The administrator may reset it."])
    assert not _names_its_owner(Account("primary", 100, name="admin"), readme)
    assert not _names_its_owner(Account("u", 10, name="user"), Counter(["Hello user"]))
    # A name that is a name still tells, as a word of its own…
    letter = Counter(["Statement for alice.b, March"])
    assert _names_its_owner(Account("a", 10, name="alice.b"), letter)
    assert _names_its_owner(Account("a", 10, name="bob"), Counter(["Signed in as bob"]))
    # …and not as a part of another word, or of an address at another's domain.
    assert not _names_its_owner(Account("a", 10, name="bob"), Counter(["bobsled timetable"]))
    assert not _names_its_owner(Account("a", 10, name="ann"), Counter(["annual report", "joann"]))
    assert not _names_its_owner(Account("a", 10, name="al"), Counter(["al"]))

    def sure(url: str, name: str, text: str) -> bool:
        seen = _Seen(url, None)  # type: ignore[arg-type]
        return _confidence(Account("o", 100, name=name), seen, Counter([text])) != Confidence.LOW

    assert not sure("http://t/README.md", "admin", "the admin signs in with a password")
    assert not sure("http://t/instructions.php", "admin", "default user: admin")
    # What the address says is still heard: an object, an administration.
    assert sure("http://t/orders/17", "admin", "x")
    assert sure("http://t/admin/users", "admin", "x")
    assert sure("http://t/app/backoffice/", "admin", "x")
    assert not sure("http://t/administrative-law.html", "admin", "x")


def test_the_bound_is_for_the_run_and_what_is_left_out_is_said() -> None:
    with serving() as shop:
        client = _client(shop)
        accounts = _accounts(shop, client, ("alice", 10), ("bob", 10))
        asked, gaps = Asked(), []
        real = access_matrix.MAX_ASKED
        access_matrix.MAX_ASKED = 2
        try:
            list(access_matrix.check(client, shop.url + "/", accounts, asked=asked, gaps=gaps))
        finally:
            access_matrix.MAX_ASKED = real
        assert sum(len(v) for v in asked.pages.values()) == 2
        assert asked.left_out > 0
        assert any("were not asked as another account" in g for g in gaps)
    assert access_matrix.request_bound(0) == 0
    assert access_matrix.request_bound(3) > access_matrix.request_bound(1) > 0


# ── the client, sending as another account ───────────────────────────────────


def test_a_request_as_another_account_is_the_scans_own_in_everything_else() -> None:
    with serving() as shop:
        client = _client(shop)
        alice = _session(shop, "alice")
        # An account the client was not handed is not one it sends as.
        with pytest.raises(ValueError, match="sign_in"):
            client.request("GET", shop.url + "/dashboard", session=alice)
        client.sign_in(alice, "alice")
        mine = client.get(shop.url + "/dashboard")
        hers = client.request("GET", shop.url + "/dashboard", session=alice)
        nobody = client.request("GET", shop.url + "/dashboard", anonymous=True)
        assert "Signed in as admin" in mine.text and "Signed in as alice" in hers.text
        assert nobody.status == 302

        # The log names who each request was sent as, and masks every
        # account's session — not only the scan's own.
        who = [r.who for r in client.records[-3:]]
        assert who == ["", "alice", "anonymous"]
        cookie = alice.cookies()["sid"]
        assert cookie not in client.masked(f"sid={cookie}")
        assert "[REDACTED:credential]" in client.masked(PASSWORDS["alice"])
        assert "[REDACTED:credential]" in client.masked(PASSWORDS["admin"])

        # Non-destructive is non-destructive whoever asks.
        with pytest.raises(NonDestructiveViolation):
            client.request("POST", shop.url + "/login", body=b"x=1", session=alice)
        # The scan's own session is never ended; a spare one may be, by GET.
        with pytest.raises(EgressDenied):
            client.request("GET", shop.url + "/logout", session=alice)
        with pytest.raises(ValueError, match="own session"):
            client.end_session(client.auth, shop.url + "/logout")
        out = client.end_session(alice, shop.url + "/logout")
        assert out.status == 302 and shop.logouts == 1
        assert "Signed in as admin" in client.get(shop.url + "/dashboard").text

        # Another account being turned away is not the scan losing its session.
        again = client.request("GET", shop.url + "/dashboard", session=alice)
        assert again.status == 302 and client.session_state == "verified"
        assert shop.logins.count("alice") == 1  # nobody signed her in again


def test_the_budget_counts_every_account() -> None:
    with serving() as shop:
        client = _client(shop, max_requests=12)
        accounts = _accounts(shop, client, ("alice", 10))
        from app.scanning.transport import RequestBudgetExhausted

        with pytest.raises(RequestBudgetExhausted):
            list(access_matrix.check(client, shop.url + "/", accounts))
        assert client.request_count <= 12


def test_a_page_guarded_for_get_alone_is_a_lead() -> None:
    """A refusal that holds for GET and not for HEAD: asked once, by HEAD,
    for a page that was refused — and reported as a lead, since a HEAD has no
    page to compare."""
    with serving(Shop(guards_get_only=True)) as shop:
        client = _client(shop)
        accounts = _accounts(shop, client, ("alice", 10))
        found = list(access_matrix.check(client, shop.url + "/", accounts))
        [by_method] = [f for f in found if f.cwe == "CWE-650"]
        assert by_method.endpoint == "/admin/reports" and by_method.param == "method"
        assert by_method.confidence == Confidence.MEDIUM and by_method.severity == Severity.MEDIUM
        assert "GET /admin/reports as 'alice' -> HTTP 403" in by_method.evidence
        assert "HEAD /admin/reports as 'alice' -> HTTP 200" in by_method.evidence
        # Nothing but GET and HEAD was sent for it.
        assert {m for m, path, _who in shop.requests if "reports" in path} <= {"GET", "HEAD"}


def test_a_page_refused_for_every_method_is_no_finding() -> None:
    """The twin: the same shop, whose rule holds for a HEAD as for a GET."""
    with serving() as shop:
        client = _client(shop)
        accounts = _accounts(shop, client, ("alice", 10))
        found = list(access_matrix.check(client, shop.url + "/", accounts))
        assert not [f for f in found if f.cwe == "CWE-650"]
