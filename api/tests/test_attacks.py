"""The destructive classes against an application that has the weaknesses, and
against pages of the same application that do not (``attack_target.py``):
what each class finds, what it leaves alone, and what it is bounded by."""

import re
from datetime import UTC, datetime, timedelta

import pytest

from app.enums import Confidence, DestructiveClass, Severity, TargetAuthKind
from app.scanning import api_attacks, attacks, destructive, markup
from app.scanning.auth import AuthSession, AuthSpec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    NonDestructiveViolation,
    RequestBudgetExhausted,
    ScopedHttpClient,
)
from tests.attack_target import Target, serving


def _client(*, allow_destructive: bool = True, max_requests: int = 0, timeout: float = 8.0):
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=allow_destructive,
        ),
        rate_limiter=RateLimiter(1000.0),
        max_requests=max_requests,
        timeout=timeout,
    )


def _run(test_class: DestructiveClass, client: ScopedHttpClient, url: str):
    return list(destructive.run_destructive_check(test_class, client, url))


@pytest.fixture
def quick_pauses(monkeypatch) -> None:
    """A one-second pause: enough to tell from a local page, and a test does
    not wait three seconds for each."""
    monkeypatch.setattr(attacks, "DELAY_SECONDS", 1)


# ── The registry ─────────────────────────────────────────────────────────────


def test_every_destructive_class_of_this_build_does_something() -> None:
    assert all(destructive.is_implemented(d) for d in DestructiveClass)
    # Each is bounded, on pages or on an API's functions (test_api_attacks.py).
    # …or by the flow a scan was asked for (test_flows.py).
    assert set(attacks.RUN_BOUND) | api_attacks.API_ONLY | destructive.FLOW_ONLY == set(
        DestructiveClass
    )


def test_a_class_a_deployment_leaves_out_is_a_stub_again(monkeypatch) -> None:
    monkeypatch.setitem(
        destructive.DESTRUCTIVE_CHECKS, DestructiveClass.BRUTE_FORCE, destructive.not_implemented
    )
    assert not destructive.is_implemented(DestructiveClass.BRUTE_FORCE)
    assert destructive.is_implemented(DestructiveClass.COMMAND_INJECTION)


# ── What a state-changing request needs ──────────────────────────────────────


def test_a_request_with_a_body_needs_the_destructive_authorization() -> None:
    with serving() as target:
        client = _client(allow_destructive=False)
        with pytest.raises(NonDestructiveViolation):
            client.request("POST", target.url + "/lookup", body=b"host=x")
        # …and a body never rides on a method that only reads.
        with pytest.raises(NonDestructiveViolation):
            _client().request("GET", target.url + "/", body=b"host=x")
        assert target.requests == []


def test_without_the_authorization_no_class_gets_a_state_changing_request_out() -> None:
    """The runner never starts a class without both keys. Started all the
    same, the transport refuses every request that is not a read: no form is
    posted, no login tried, no file sent."""
    with serving() as target:
        client = _client(allow_destructive=False)
        for test_class in DestructiveClass:
            _run(test_class, client, target.url + "/")
        assert not [r for r in target.requests if r[0] != "GET"]
        assert target.commands == [] and target.logins == [] and target.files == {}


# ── Active SQL injection ─────────────────────────────────────────────────────


def test_sql_injection_is_found_where_a_condition_is_followed_and_not_where_it_is_not() -> None:
    with serving() as target:
        found = _run(DestructiveClass.ACTIVE_SQL_INJECTION, _client(), target.url + "/")
    by_place = {(f.endpoint, f.param): f for f in found}
    # A number pasted into the query, and text pasted between wildcards.
    assert set(by_place) >= {("/item", "id"), ("/search", "q")}
    for place in (("/item", "id"), ("/search", "q")):
        f = by_place[place]
        assert f.title == f"SQL injection in parameter '{place[1]}'"
        assert (f.severity, f.confidence, f.cwe) == (Severity.CRITICAL, Confidence.HIGH, "CWE-89")
        assert f.test_class == "active_sql_injection"
        assert "the page as it is" in f.evidence and "gone" in f.evidence
    # The same pages with the value passed as a parameter: nothing, although
    # one of them writes the value back into the page.
    assert not {p for p in by_place if p[0].startswith("/safe")}


def test_a_page_that_changes_by_itself_is_not_taken_for_one_that_follows_a_condition() -> None:
    """A page that prints how long it took, read at an unlucky moment: the
    same figure for the page as it is and for each true condition, another
    for two false ones. Two pairs are not proof. Asked again — as it is, true,
    false — the figure moves by itself, and nothing is filed."""
    with serving() as target:
        client = _client()
        found = _run(
            DestructiveClass.ACTIVE_SQL_INJECTION, client, target.url + "/safe-clock?q=unread"
        )
        asked = [path for _method, path in target.requests if path.startswith("/safe-clock")]
    assert found == []
    # It got as far as asking the page as it is once more, and stopped there:
    # no second condition was tried on a page that had shown it varies.
    assert asked[8] == "/safe-clock?q=unread"
    assert sum("%27+AND+%27" in path for path in asked) == 4
    # (The second way of writing a condition begins by closing a wildcard.)
    assert not any("unread%25%27+AND" in path for path in asked)
    assert len(asked) <= 1 + attacks.SQL_REQUESTS_PER_POINT


def test_a_condition_that_is_followed_is_asked_again_before_it_is_believed() -> None:
    with serving() as target:
        found = _run(DestructiveClass.ACTIVE_SQL_INJECTION, _client(), target.url + "/item?id=1")
        asked = [path for _method, path in target.requests]
    assert [(f.endpoint, f.param, f.confidence) for f in found] == [
        ("/item", "id", Confidence.HIGH)
    ]
    assert f"{2 + attacks.CONFIRM_ROUNDS} times over" in found[0].description
    # Two pairs, then the page as it is and a pair, CONFIRM_ROUNDS times.
    conditions = sum("AND" in path.upper() for path in asked)
    assert conditions == 2 * (2 + attacks.CONFIRM_ROUNDS)
    # (The page is read once to find its parameters, and twice as it is.)
    assert asked.count("/item?id=1") == 3 + attacks.CONFIRM_ROUNDS
    assert len(asked) <= 1 + attacks.SQL_REQUESTS_PER_POINT


def test_sql_conditions_are_never_ones_that_are_true_for_every_row() -> None:
    with serving() as target:
        _run(DestructiveClass.ACTIVE_SQL_INJECTION, _client(), target.url + "/")
        sent = " ".join(path for _method, path in target.requests).upper()
    assert "+AND+" in sent
    assert "+OR+" not in sent and "UNION" not in sent and "DROP" not in sent


def test_a_database_that_only_pauses_is_found_by_the_pause(quick_pauses) -> None:
    with serving() as target:
        found = _run(
            DestructiveClass.ACTIVE_SQL_INJECTION, _client(), target.url + "/quiet-item?id=1"
        )
    assert [(f.endpoint, f.param, f.severity) for f in found] == [
        ("/quiet-item", "id", Severity.CRITICAL)
    ]
    assert "pause" in found[0].description and "with a pause of 0" in found[0].evidence


def test_a_pause_is_not_asked_for_when_the_scan_would_not_wait_for_it() -> None:
    with serving() as target:
        client = _client(timeout=2.0)
        assert (
            _run(DestructiveClass.ACTIVE_SQL_INJECTION, client, target.url + "/quiet-item?id=1")
            == []
        )
        assert not [p for _m, p in target.requests if "SLEEP" in p.upper()]


def test_a_quote_that_only_breaks_the_query_is_reported_as_suspected(monkeypatch) -> None:
    """A database error and no condition followed: the weaker finding, said
    to be one."""
    monkeypatch.setattr(attacks, "_sql_conditions", lambda *args, **kw: [])
    with serving() as target:
        found = _run(
            DestructiveClass.ACTIVE_SQL_INJECTION, _client(timeout=2.0), target.url + "/item?id=1"
        )
    assert len(found) == 1
    assert found[0].title.endswith("(possible SQL injection)")
    assert (found[0].severity, found[0].confidence) == (Severity.HIGH, Confidence.MEDIUM)
    assert "SQLite" in found[0].description


# ── Command injection ────────────────────────────────────────────────────────


def test_command_injection_is_found_by_what_the_command_printed() -> None:
    with serving() as target:
        found = _run(DestructiveClass.COMMAND_INJECTION, _client(timeout=2.0), target.url + "/")
        commands = list(target.commands)
    places = {(f.endpoint, f.param) for f in found}
    # The page that runs the value; not the one that only shows it, and not
    # the pages whose values go to a database.
    assert places == {("/lookup", "host")}
    f = found[0]
    assert (f.severity, f.confidence, f.cwe) == (Severity.CRITICAL, Confidence.HIGH, "CWE-78")
    assert "×" in f.evidence
    # Nothing was run but the commands that print a product.
    allowed = [
        re.escape(tail).replace(r"\{a\}", r"\d+").replace(r"\{b\}", r"\d+")
        for tail in attacks._PRINTS
    ]
    injected = [
        c.split("looking up localhost", 1)[1].removesuffix(" > /dev/null") for c in commands
    ]
    assert len(injected) > 3
    assert all(c == "" or any(re.fullmatch(a, c) for a in allowed) for c in injected), injected


def test_a_command_that_shows_nothing_is_found_by_the_pause(quick_pauses) -> None:
    with serving() as target:
        client = _client()
        # The form is on the index; its page is where the check is run.
        found = [
            f
            for f in _run(DestructiveClass.COMMAND_INJECTION, client, target.url + "/")
            if f.endpoint == "/quiet-lookup"
        ]
    assert len(found) == 1
    assert (found[0].severity, found[0].confidence) == (Severity.CRITICAL, Confidence.MEDIUM)
    assert "timing alone" in found[0].description


# ── What is left alone ───────────────────────────────────────────────────────


def test_a_form_named_for_deleting_is_not_attacked_and_the_stage_says_so() -> None:
    with serving() as target:
        client = _client(timeout=2.0)
        for test_class in (
            DestructiveClass.ACTIVE_SQL_INJECTION,
            DestructiveClass.COMMAND_INJECTION,
        ):
            _run(test_class, client, target.url + "/")
            assert (
                '/account/delete is named for what sending it does ("delete")'
                in destructive.notes(client, test_class)
            )
        assert target.deleted == 0
        assert ("POST", "/account/delete") not in target.requests


def test_a_parameter_is_attacked_once_however_many_pages_show_it() -> None:
    with serving() as target:
        client = _client(timeout=2.0)
        first = _run(DestructiveClass.ACTIVE_SQL_INJECTION, client, target.url + "/")
        sent = len(target.requests)
        # The same page again (as a crawl meets the same links on every page).
        again = _run(DestructiveClass.ACTIVE_SQL_INJECTION, client, target.url + "/")
        assert first and again == []
        # Nothing but the page itself was there to ask for, and it was read already.
        assert len(target.requests) == sent


def test_a_class_stays_inside_what_the_plan_counted_for_it() -> None:
    with serving() as target:
        for test_class in DestructiveClass:
            client = _client()
            before = len(target.requests)
            _run(test_class, client, target.url + "/")
            sent = len(target.requests) - before
            bound = destructive.request_bound(test_class)
            assert sent <= attacks.page_reads(1) + bound, test_class


def test_the_request_budget_ends_a_class_and_keeps_what_it_found() -> None:
    with serving() as target:
        # Enough for one parameter to be proven (it is asked again before it
        # is believed) and not for the pages that come after it.
        budget = 40
        client = _client(max_requests=budget, timeout=2.0)
        kept = []
        with pytest.raises(RequestBudgetExhausted):
            for f in destructive.run_destructive_check(
                DestructiveClass.ACTIVE_SQL_INJECTION, client, target.url + "/"
            ):
                kept.append(f)
        assert len(target.requests) == budget
        # What it had proven before the budget ran out is kept.
        assert [f.endpoint for f in kept] == ["/search"]


# ── Brute force ──────────────────────────────────────────────────────────────


def test_a_default_password_is_found_and_the_guessing_stops_there() -> None:
    with serving() as target:
        client = _client()
        found = _run(DestructiveClass.BRUTE_FORCE, client, target.url + "/")
        logins = list(target.logins)
    assert len(found) == 1
    f = found[0]
    assert f.title == "Login accepts default credentials (admin)"
    assert (f.severity, f.confidence, f.cwe) == (Severity.CRITICAL, Confidence.HIGH, "CWE-1392")
    assert (f.endpoint, f.param) == ("/login", "username")
    assert "sent on to /dashboard" in f.evidence
    # The password that worked is not written down: the entry of the list is.
    accepted = attacks.DEFAULT_CREDENTIALS[2]
    assert accepted == ("admin", "admin123") and "admin123" not in f.evidence
    assert f"the password {attacks.MASK} (entry 3 of the " in f.evidence
    # The list in order up to the pair that was accepted, a wrong password
    # before it and one after, and nothing more.
    guesses = [pair for pair in logins if not pair[0].startswith("riftscope")]
    assert guesses == list(attacks.DEFAULT_CREDENTIALS[:3])
    assert logins[0][0].startswith("riftscope") and logins[-1][0].startswith("riftscope")
    # Each attempt came with the token and the cookie of the form it was read from.
    assert len(logins) == len(guesses) + 2


def test_a_login_that_holds_is_reported_only_for_not_limiting_attempts() -> None:
    with serving(Target(password="Zx9!long-and-not-on-any-list")) as target:
        found = _run(DestructiveClass.BRUTE_FORCE, _client(), target.url + "/")
        assert len(target.logins) == len(attacks.DEFAULT_CREDENTIALS) + 2
    assert [f.title for f in found] == ["Login does not limit repeated failed attempts"]
    assert (found[0].severity, found[0].confidence, found[0].cwe) == (
        Severity.MEDIUM,
        Confidence.LOW,
        "CWE-307",
    )


def test_a_login_that_begins_to_refuse_ends_the_guessing_without_a_finding() -> None:
    with serving(Target(password="Zx9!long-and-not-on-any-list", lock_after=4)) as target:
        client = _client()
        assert _run(DestructiveClass.BRUTE_FORCE, client, target.url + "/") == []
        # The first wrong one and three guesses were taken; the next was refused.
        assert len(target.logins) == 4
        assert "began to refuse after 4 attempt(s) (HTTP 429)" in destructive.notes(
            client, DestructiveClass.BRUTE_FORCE
        )


def test_a_login_form_is_guessed_at_once_in_a_run() -> None:
    with serving() as target:
        client = _client()
        _run(DestructiveClass.BRUTE_FORCE, client, target.url + "/")
        sent = len(target.logins)
        _run(DestructiveClass.BRUTE_FORCE, client, target.url + "/login")
        assert len(target.logins) == sent


def _signed_in(target: Target, spec: AuthSpec) -> ScopedHttpClient:
    client = _client()
    client.auth = AuthSession(spec, target.url)
    return client


def test_a_signed_in_scan_guesses_as_a_visitor_who_is_not_signed_in() -> None:
    """The scan's session is shown no login form. The class reads the page
    again without the session, and what it sends carries none of it."""
    with serving() as target:
        client = _signed_in(
            target, AuthSpec(kind=TargetAuthKind.COOKIE, static_cookie="session=s3ss")
        )
        found = _run(DestructiveClass.BRUTE_FORCE, client, target.url + "/")
        assert [f.title for f in found] == ["Login accepts default credentials (admin)"]
        # Had an attempt carried the scan's cookie, the token check would
        # have refused it before the password was looked at.
        assert len(target.logins) == 5
        assert attacks.page_reads(3, signed_in=True) == 6


def test_the_account_the_scan_signs_in_with_is_not_guessed_at() -> None:
    with serving(Target(password="Zx9!long-and-not-on-any-list")) as target:
        client = _signed_in(
            target,
            AuthSpec(
                kind=TargetAuthKind.COOKIE,
                static_cookie="session=s3ss",
                login_fields={"username": "admin", "password": "the-scans-own"},
            ),
        )
        _run(DestructiveClass.BRUTE_FORCE, client, target.url + "/")
        guessed = {user for user, _password in target.logins}
        assert "admin" not in guessed and "root" in guessed


def test_a_form_with_two_passwords_is_not_a_login() -> None:
    page = (
        '<form method="post" action="/password"><input type="text" name="user">'
        '<input type="password" name="new"><input type="password" name="again"></form>'
        '<form method="post" action="/signin"><input type="email" name="email">'
        '<input type="password" name="pw"></form>'
    )
    doc = markup.parse(page)
    logins = [attacks._login_of("http://t.example/x", doc, f) for f in doc.forms]
    assert logins[0] is None
    assert logins[1] is not None
    assert (logins[1].action, logins[1].user, logins[1].user_kind, logins[1].password) == (
        "http://t.example/signin",
        "email",
        "email",
        "pw",
    )


# ── File-upload abuse ────────────────────────────────────────────────────────


def test_an_upload_folder_that_runs_scripts_is_found_and_the_files_are_named() -> None:
    with serving() as target:
        client = _client()
        found = _run(DestructiveClass.FILE_UPLOAD_ABUSE, client, target.url + "/")
        files = dict(target.files)
        note = destructive.notes(client, DestructiveClass.FILE_UPLOAD_ABUSE)
    assert [f.title for f in found] == ["Uploaded script is executed by the server"]
    f = found[0]
    assert (f.severity, f.cwe, f.endpoint, f.param) == (
        Severity.CRITICAL,
        "CWE-434",
        "/upload",
        "document",
    )
    # It stopped at the script that ran: the page of markup and that script.
    assert sorted(name.rsplit(".", 1)[1] for name in files) == ["html", "php"]
    # What a file holds: a marker and one multiplication.
    php = next(body for name, body in files.items() if name.endswith(".php")).decode()
    assert php.startswith("riftscope-upload-") and "<?php echo " in php and "system" not in php
    # The stage says what was left behind, by the one name they share.
    assert "2 file(s) named riftscope-upload-" in note and "are still there" in note
    assert all(name in note for name in files)


def test_an_upload_folder_that_only_serves_what_it_is_sent() -> None:
    with serving(Target(uploads="show")) as target:
        found = _run(DestructiveClass.FILE_UPLOAD_ABUSE, _client(), target.url + "/")
    # Served HTML outranks a script that is shown and not run.
    assert [f.title for f in found] == ["Uploaded HTML is served from the application's own origin"]
    assert found[0].severity == Severity.MEDIUM


def test_an_upload_that_takes_pictures_only_gives_no_finding() -> None:
    with serving(Target(uploads="refuse")) as target:
        client = _client()
        assert _run(DestructiveClass.FILE_UPLOAD_ABUSE, client, target.url + "/") == []
        assert target.files == {}
        assert destructive.notes(client, DestructiveClass.FILE_UPLOAD_ABUSE) == ""


def test_an_upload_that_goes_by_what_the_browser_says_is_found_by_the_disguised_script() -> None:
    with serving(Target(uploads="refuse", trusts_mime=True)) as target:
        found = _run(DestructiveClass.FILE_UPLOAD_ABUSE, _client(), target.url + "/")
    assert [f.title for f in found] == ["Uploaded script is executed by the server"]
    assert "(sent as image/gif)" in found[0].evidence


# ── Reading a form ───────────────────────────────────────────────────────────


def test_a_form_is_sent_the_way_a_browser_sends_it() -> None:
    doc = markup.parse(
        '<form method="post" action="/order" enctype="multipart/form-data">'
        '<input type="hidden" name="csrf" value="abc"><input name="qty">'
        '<input type="email" name="mail">'
        '<select name="size"><option value="m">M</option><option value="l" selected>L</option>'
        '</select><select name="colour"><option value="">Choose</option>'
        '<option value="red">Red</option></select>'
        '<input type="checkbox" name="gift"><input type="checkbox" name="wrap" value="yes" checked>'
        '<label><input type="checkbox" name="terms"> I agree to the terms</label>'
        '<input type="radio" name="post" value="slow"><input type="radio" name="post" value="fast">'
        '<input type="radio" name="when" value="am">'
        '<input type="radio" name="when" value="pm" checked>'
        '<input type="file" name="note"><textarea name="text"></textarea>'
        '<textarea name="memo">\nTwo\nlines</textarea>'
        '<div hidden><input name="website"></div><input name="total" value="9" disabled>'
        '<button name="buy" value="now">Buy</button>'
        '<input type="submit" name="save" value="Save"></form>'
    )
    form = doc.forms[0]
    assert form.enctype == "multipart/form-data"
    assert attacks._form_fields(form) == [
        ("csrf", "abc"),
        # A text field the page leaves empty: something of its kind.
        ("qty", "1"),
        ("mail", "riftscope@riftscope.invalid"),
        # The option the page shows as chosen; the first real one, where it shows none.
        ("size", "l"),
        ("colour", "red"),
        # The boxes the page ticks — and the consent to its terms — and no other.
        ("wrap", "yes"),
        ("terms", "on"),
        # The button of a group the page chose; the first, where it chose none.
        ("post", "slow"),
        ("when", "pm"),
        ("text", "1"),
        ("memo", "Two\r\nlines"),
        # A field no visitor sees is left as it is: filled in, it gives a robot away.
        ("website", ""),
        # The button it is sent with, a <button> as well. Nothing for a file,
        # a box that is not ticked, or a field the page disables.
        ("buy", "now"),
    ]
    # Written into: what the application reads as text, and not its token.
    assert attacks._injectable(form) == [
        "qty",
        "mail",
        "size",
        "colour",
        "text",
        "memo",
        "website",
        "total",
    ]


def test_a_form_is_attacked_one_field_at_a_time_and_otherwise_as_its_page_has_it() -> None:
    usual = {
        "csrf_token": "t0k3n",
        "nick": "ada",
        "digest": "1",
        "theme": "dark",
        "lang": "id",
        "about": "Line one\r\nLine two",
        "website": "",
        "save": "yes",
    }
    with serving() as target:
        page = target.url + "/preferences"
        _run(DestructiveClass.ACTIVE_SQL_INJECTION, _client(timeout=2.0), page)
        sent, trapped, came_from = list(target.preferences), target.trapped, set(target.came_from)
    attacked: set[str] = set()
    for pairs in sent:
        got = dict(pairs)
        assert len(got) == len(pairs)  # nothing twice
        changed = {name for name in usual.keys() | got.keys() if usual.get(name) != got.get(name)}
        # One field differs from what a browser would send, or none (the form
        # as it is, which each field's probes are held up against).
        assert len(changed) <= 1, pairs
        attacked |= changed
    # Every field a value can be written into — the one the page disables
    # too, which only its own probes send.
    assert attacked == {"nick", "lang", "about", "website", "frozen"}
    assert not any("newsletter" in dict(pairs) for pairs in sent)  # never ticked
    # Only the probes of the field no visitor sees filled it in.
    assert trapped == sum(1 for pairs in sent if dict(pairs)["website"])
    assert 0 < trapped < len(sent)
    # Each said where it came from: the site, and the page the form is on.
    assert came_from == {("/preferences", target.url, page)}


def test_a_form_that_guards_against_forged_requests_is_reached_all_the_same() -> None:
    """A framework's guard refuses a request that does not say it comes from
    the site's own pages, before it reads a field. Sent as a browser sends
    it, the form is read, and what is wrong behind it is found."""
    with serving(Target(checks_origin=True)) as target:
        commands = _run(DestructiveClass.COMMAND_INJECTION, _client(timeout=2.0), target.url + "/")
        assert {(f.endpoint, f.param) for f in commands} == {("/lookup", "host")}
        logins = _run(DestructiveClass.BRUTE_FORCE, _client(), target.url + "/")
        assert [f.title for f in logins] == ["Login accepts default credentials (admin)"]
        files = _run(DestructiveClass.FILE_UPLOAD_ABUSE, _client(), target.url + "/")
        assert [f.title for f in files] == ["Uploaded script is executed by the server"]
        assert target.forged == 0
        came_from = {path: (origin, referer) for path, origin, referer in target.came_from}
    assert came_from["/lookup"] == (target.url, target.url + "/")
    assert came_from["/upload"] == (target.url, target.url + "/")
    assert came_from["/login"] == (target.url, target.url + "/login")
