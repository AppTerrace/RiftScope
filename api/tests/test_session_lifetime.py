"""How long a session lasts, what stands beside it and what names it
(app/scanning/session_lifetime.py): two sessions at once, a session left
idle, how an identifier is made, and the "remember me" cookie — against the
shop of tests/roles_app.py set to do each wrongly, and to do it properly."""

import base64
import secrets
import time
import uuid

import pytest

from app.enums import Confidence, Severity
from app.scanning import session_checks, session_lifetime
from app.scanning.access_matrix import Account
from app.scanning.session_lifetime import Held
from tests.roles_app import PASSWORDS, Shop, serving
from tests.test_session_checks import _client, _consistent, _run, _session

CONCURRENT = "Earlier session stays signed in after another sign-in, and no page says so"
IDLE = "Session is still signed in after a stated time without a request"


def _titles(found) -> list[str]:
    return [f.title for f in found]


# ── two sessions at once ─────────────────────────────────────────────────────


def test_an_earlier_session_that_stands_unnoticed_is_said_as_information() -> None:
    with serving(Shop(tells_sessions=False)) as shop:
        found, gaps, client = _run(shop, "alice")
        [f] = found
        assert f.title == CONCURRENT
        # Information: many applications allow it on purpose.
        assert (f.severity, f.confidence, f.cwe) == (Severity.INFO, Confidence.MEDIUM, "CWE-613")
        assert (f.endpoint, f.param) == ("/dashboard", "concurrent-sessions")
        assert "the first session held -> HTTP 200" in f.evidence
        for sid in shop.sessions:
            assert sid not in f.evidence + f.description
        assert gaps == []
        _consistent(found)
        # The first session was asked with what it held, and is still alice's.
        assert "Signed in as admin" in client.get(shop.url + "/dashboard").text


def test_an_application_that_shows_the_other_session_is_told_nothing() -> None:
    with serving(Shop(tells_sessions=True)) as shop:
        found, gaps, _client_ = _run(shop, "alice")
        assert found == [] and gaps == []


def test_an_application_that_ends_the_earlier_session_is_told_nothing() -> None:
    with serving(Shop(tells_sessions=False, single_session=True)) as shop:
        found, _gaps, _client_ = _run(shop, "alice")
        assert CONCURRENT not in _titles(found)


def test_without_a_logged_in_check_two_sessions_are_not_judged() -> None:
    with serving(Shop(tells_sessions=False)) as shop:
        found, _gaps, _client_ = _run(shop, "alice", check=False)
        assert CONCURRENT not in _titles(found)


# ── an idle session ──────────────────────────────────────────────────────────


class _Clock:
    """A clock a test moves: the run never waits."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _idle_run(shop: Shop, minutes: int, passed_minutes: float):
    client = _client(shop, _session(shop, "admin"))
    alice = _session(shop, "alice")
    client.sign_in(alice, "alice")
    accounts = [
        Account("primary", 100, client.auth, own=True, name="admin"),
        Account("alice", 10, alice, name="alice"),
    ]
    said: list[str] = []
    clock = _Clock()
    session_lifetime.note_idle(client, shop.url + "/", accounts, minutes, said=said, clock=clock)
    before = len(shop.requests)
    clock.now += passed_minutes * 60
    found = list(session_lifetime.ask_idle(client, said=said, clock=clock))
    return found, said, shop.requests[before:], client


def test_a_session_still_signed_in_after_the_stated_wait_is_found() -> None:
    with serving() as shop:
        found, said, asked, client = _idle_run(shop, 15, 17)
        [f] = found
        assert f.title == IDLE
        assert (f.cwe, f.severity, f.confidence) == ("CWE-613", Severity.LOW, Confidence.HIGH)
        assert (f.endpoint, f.param) == ("/dashboard", "idle-session")
        # It says how long, and what the settings name.
        assert "for 17 minutes (the stated wait: 15)" in f.evidence
        assert said == [] and f.test_class == "session_management"
        _consistent(found)
        # Asked late and only then: the logged-in check without a session,
        # and with the idle one.
        assert [(m, p) for m, p, _w in asked] == [("GET", "/dashboard"), ("GET", "/dashboard")]
        # A second question asks nothing: the session was asked once.
        assert list(session_lifetime.ask_idle(client, said=said)) == []


def test_a_session_that_ended_by_itself_is_not_a_finding() -> None:
    with serving(Shop(idle_seconds=0.2)) as shop:
        client = _client(shop, _session(shop, "admin"))
        accounts = [Account("primary", 100, client.auth, own=True, name="admin")]
        said: list[str] = []
        clock = _Clock()
        session_lifetime.note_idle(client, shop.url + "/", accounts, 1, said=said, clock=clock)
        time.sleep(0.4)  # the shop ends a session nobody used for 0.2 s
        clock.now += 61
        assert list(session_lifetime.ask_idle(client, said=said, clock=clock)) == []
        assert said == []


def test_a_run_that_ends_before_the_wait_asks_nothing_and_says_so() -> None:
    with serving() as shop:
        found, said, asked, _client_ = _idle_run(shop, 30, 4)
        assert found == [] and asked == []
        [why] = said
        assert "4 minute(s) after it was made, before the wait of 30 minute(s)" in why


def test_no_wait_named_means_no_session_is_left() -> None:
    with serving() as shop:
        found, said, asked, _client_ = _idle_run(shop, 0, 90)
        assert found == [] and said == [] and asked == []
        assert shop.logins == ["admin", "alice"]


def test_the_wait_is_held_to_an_hour_and_the_plan_counts_the_test() -> None:
    with serving() as shop:
        found, said, _asked, _client_ = _idle_run(shop, 600, 61)
        assert _titles(found) == [IDLE] and "(the stated wait: 60)" in found[0].evidence
    assert session_checks.request_bound(4, idle=True) == session_checks.request_bound(
        4
    ) + session_lifetime.idle_bound(4)


def test_an_idle_session_needs_a_form_sign_in_and_a_logged_in_check() -> None:
    with serving() as shop:
        client = _client(shop, _session(shop, "admin", check=False))
        accounts = [Account("primary", 100, client.auth, own=True, name="admin")]
        said: list[str] = []
        session_lifetime.note_idle(client, shop.url + "/", accounts, 10, said=said)
        assert any("no logged-in check" in s for s in said)
        assert list(session_lifetime.ask_idle(client, said=said)) == []
        assert shop.logins == ["admin"]


# ── how an identifier is made ────────────────────────────────────────────────


def _held(*values: str, cookie: str = "sid", name: str = "alice") -> list[Held]:
    return [Held(f"session {n}", name, cookie, value) for n, value in enumerate(values)]


def _made(held, **more):
    return list(session_lifetime.identifiers(held, "/login", **more))


@pytest.mark.parametrize(
    "make",
    [
        lambda: secrets.token_hex(12),
        lambda: secrets.token_hex(16),
        lambda: secrets.token_urlsafe(24),
        lambda: secrets.token_urlsafe(32),
        lambda: str(uuid.uuid4()),
        lambda: secrets.token_hex(16).upper(),
        lambda: base64.b64encode(secrets.token_bytes(24)).decode(),
        lambda: str(secrets.randbelow(10**18)).zfill(18),
    ],
)
def test_random_identifiers_of_the_usual_shapes_are_not_reported(make) -> None:
    for _round in range(40):
        assert _made(_held(make(), make(), make(), make())) == []


def test_identifiers_that_count_upwards_are_found() -> None:
    found = _made(_held("1041", "1042", "1044"))
    [f] = found
    assert f.title == "Session identifier counts upwards from one sign-in to the next"
    assert (f.cwe, f.severity, f.confidence) == ("CWE-330", Severity.HIGH, Confidence.HIGH)
    assert f.param == "sid (counts)" and "the highest 3 above the lowest" in f.evidence
    # No identifier is in what is said of them.
    assert "1041" not in f.evidence + f.description
    _consistent(found)
    # Two samples are a lead; a number behind the same text counts too, and
    # so does hexadecimal of one length.
    [two] = _made(_held("sess-000917", "sess-000918"))
    assert two.confidence == Confidence.MEDIUM
    assert _titles(_made(_held("00a1ff", "00a200", "00a203"))) == [f.title]
    # Numbers far apart do not count.
    assert _made(_held("104100", "998877")) == []


def test_identifiers_that_differ_in_a_few_characters_are_a_lead() -> None:
    same = "5e55104f00d1e7a6b8c9"
    found = _made(_held(same + "a1b2", same + "0c3d", same + "77e0"))
    [f] = found
    assert f.title == "Session identifier differs in only a few characters between sign-ins"
    assert (f.severity, f.confidence) == (Severity.MEDIUM, Confidence.MEDIUM)
    assert "24 characters each" in f.evidence and same not in f.evidence
    _consistent(found)


def test_an_identifier_that_decodes_to_the_account_or_the_time_is_a_lead() -> None:
    now = 1_800_000_000
    named = base64.b64encode(b"alice:session:9f3c").decode()
    [f] = _made(_held(named), now=now)
    assert f.title == "Session identifier holds the account's name"
    assert "decoded from base64" in f.evidence and "alice" not in f.evidence
    assert (f.severity, f.confidence) == (Severity.MEDIUM, Confidence.MEDIUM)
    # In hex, and as it is.
    assert _titles(_made(_held(b"user=alice;n=4".hex()), now=now)) == [f.title]
    assert _titles(_made(_held("alice-7731-zz"), now=now)) == [f.title]
    # The time: digits of about now in one identifier, or the first eight
    # hexadecimal digits of each of two or more.
    begins = [f"{now - 40:08x}" + "9f" * 8, f"{now - 20:08x}" + "3c" * 8]
    [timed] = _made(_held(*begins), now=now)
    assert timed.title == "Session identifier holds the time it was made"
    assert (timed.severity, timed.confidence) == (Severity.LOW, Confidence.MEDIUM)
    assert "each of the 2 identifiers" in timed.evidence
    assert all(b not in timed.evidence + timed.description for b in begins)
    assert _titles(_made(_held(f"k{now - 3}q"), now=now)) == [timed.title]
    _consistent([f, timed])
    # One random value begins with the time of about now once in some ten
    # thousand: alone, or beside one that does not, it is not reported.
    assert _made(_held(begins[0]), now=now) == []
    assert _made(_held(begins[0], secrets.token_hex(16)), now=now) == []
    # A time of another year is not "the time it was made"; a user name that
    # is part of another word is not the account.
    then = now - 400 * 86400
    assert _made(_held(f"{then:08x}" + "9f" * 8, f"{then + 20:08x}" + "3c" * 8), now=now) == []
    assert _made(_held("malice-4471-zz-9q"), now=now) == []


def test_what_is_not_an_identifier_is_left_alone() -> None:
    now = 1_800_000_000
    # A signed token says what it says by design: the session check reads it.
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl"
    assert session_lifetime.held_by("x", "alice", None) == []
    assert _made(_held(token, token + "x"), now=now) == []
    # A cookie that is no session: a language, a time zone, an anti-CSRF token.
    for cookie in ("lang", "csrftoken", "theme", "tz"):
        assert _made(_held("1041", "1042", cookie=cookie), now=now) == []
    # Where a cookie is named as the session, the others are not looked at.
    mixed = _held("1041", "1042", cookie="visits") + _held(
        secrets.token_hex(12), secrets.token_hex(12), cookie="PHPSESSID"
    )
    assert _made(mixed, now=now) == []
    # Where none is, a short value is no session: the time of the last visit
    # differs from one sign-in to the next, and is not reported.
    assert _made(_held(str(now - 30), str(now - 20), cookie="last_visit"), now=now) == []
    # A long one stands for the session whatever its name.
    [counts] = _made(_held("app-0000000000917", "app-0000000000918", cookie="_shop"), now=now)
    assert counts.title == "Session identifier counts upwards from one sign-in to the next"


@pytest.mark.parametrize(
    ("style", "title"),
    [
        ("counter", "Session identifier counts upwards from one sign-in to the next"),
        ("alike", "Session identifier differs in only a few characters between sign-ins"),
        ("named", "Session identifier holds the account's name"),
        ("timed", "Session identifier holds the time it was made"),
    ],
)
def test_a_run_reads_the_identifiers_of_the_sessions_it_made(style: str, title: str) -> None:
    with serving(Shop(sid_style=style)) as shop:
        found, _gaps, _client_ = _run(shop, "alice")
        assert title in _titles(found)
        made = [f for f in found if f.cwe == "CWE-330"]
        assert all(f.endpoint == "/login" for f in made)
        for sid in shop.sessions:
            assert all(sid not in f.evidence + f.description for f in made)
        _consistent(found)
        # Nothing was sent for it: the logins and the GETs of the other tests.
        assert shop.logins.count("alice") == 2 and shop.logins.count("admin") == 1


# ── the "remember me" cookie ─────────────────────────────────────────────────


def test_a_remember_me_cookie_that_holds_the_password_is_found() -> None:
    with serving(Shop(remember="password")) as shop:
        found, gaps, _client_ = _run(shop, "alice")
        [f] = found
        assert f.title == "Remember-me cookie holds the account's password"
        assert (f.cwe, f.severity, f.confidence) == ("CWE-539", Severity.HIGH, Confidence.HIGH)
        assert (f.endpoint, f.param) == ("/login", "remember (password)")
        assert "decoded from base64" in f.evidence
        for secret in PASSWORDS.values():
            assert secret not in f.evidence + f.description
        assert gaps == []
        _consistent(found)
        # One more sign-in of the spare account, with the box ticked.
        assert shop.logins.count("alice") == 3 and shop.logins.count("admin") == 1


def test_a_remember_me_cookie_that_names_the_account_is_a_lead() -> None:
    with serving(Shop(remember="name")) as shop:
        found, _gaps, _client_ = _run(shop, "alice")
        [f] = found
        assert f.title == "Remember-me cookie holds the account's name in a readable form"
        assert (f.severity, f.confidence) == (Severity.LOW, Confidence.MEDIUM)
        assert "as it is, it holds the account's user name" in f.evidence
        assert "alice" not in f.evidence.replace("'alice'", "")
        _consistent(found)


def test_a_remember_me_cookie_without_the_session_cookies_flags_is_found() -> None:
    with serving(Shop(remember="bare")) as shop:
        found, _gaps, _client_ = _run(shop, "alice")
        [f] = found
        assert f.title == "Remember-me cookie is set without a flag the session cookie has"
        assert (f.cwe, f.severity, f.confidence) == ("CWE-1004", Severity.LOW, Confidence.HIGH)
        assert "without HttpOnly, SameSite" in f.evidence and "sid" in f.evidence
        _consistent(found)


def test_a_sound_remember_me_cookie_and_a_form_without_the_box_report_nothing() -> None:
    with serving(Shop(remember="sound")) as shop:
        found, gaps, _client_ = _run(shop, "alice")
        assert found == [] and gaps == []
        assert shop.logins.count("alice") == 3  # the box was ticked once
    with serving() as shop:
        found, _gaps, _client_ = _run(shop, "alice")
        assert found == [] and shop.logins.count("alice") == 2  # no box: no further sign-in
