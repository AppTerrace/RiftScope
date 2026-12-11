"""A login the scan's own browser signs in to (app/scanning/auth.py,
render_page.cjs ``login``): a page built by script that keeps its token in
the page, single sign-on through another host, and a recorded login — against
an application that has all three (tests/sso_app.py). And what holds the
browser while it signs in: every request is the scan's, a POST is sent for
the login and for nothing else, and a sign-in host is reachable for the
login and for nothing else."""

import json
import os
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs

import pytest

from app.config import get_settings
from app.enums import TargetAuthKind
from app.scanning import login_steps, render, totp
from app.scanning.auth import AuthError, AuthSession, build_auth_spec, sign_in_hosts
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import EgressDenied, NonDestructiveViolation, ScopedHttpClient
from tests.sso_app import PASSWORD, USER, Sso, serving

TOTP_SECRET = "JBSWY3DPEHPK3PXP"


def _spec(sso: Sso, login: str, check: str, marker: str, **config):
    return build_auth_spec(
        kind=TargetAuthKind.BROWSER,
        config={
            "login_url": f"{sso.url}{login}",
            "username": USER,
            "logged_in_url": f"{sso.url}{check}",
            "logged_in_contains": marker,
            **config,
        },
        secret={"password": PASSWORD, "totp_secret": TOTP_SECRET},
    )


def _client(sso: Sso, spec=None, *, port_bound: bool = False) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=False,
            allowed_ports=frozenset({sso.port}) if port_bound else None,
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=8.0,
        user_agent="RiftScope-test/1.0",
        auth=AuthSession(spec, sso.url) if spec is not None else None,
    )


@pytest.fixture
def chromium(monkeypatch) -> None:
    """Skip where a browser cannot be started; as root, without its sandbox."""
    if not render.available():
        pytest.skip("Node is not installed: the browser login is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)


def _prepared(client: ScopedHttpClient) -> None:
    try:
        client.prepare()
    except AuthError as e:
        if "did not start" in str(e):
            pytest.skip(f"no browser here: {e}")
        raise


# ── in a real browser ────────────────────────────────────────────────────────


def test_a_login_built_by_script_is_signed_in_to_and_its_token_carried(chromium) -> None:
    with serving() as sso:
        client = _client(sso, _spec(sso, "/signin", "/api/me", USER))
        _prepared(client)
        session = client.auth
        assert session.verified and session.bearer_token() in sso.tokens
        # The e-mail on one page, the password on the next: found by looking.
        assert [s.split(" at ")[0] for s in session.browser_steps] == [
            "typed the user name and sent the form",
            "typed the password and sent the form",
        ]
        # The scan's own client now asks as that account.
        assert client.get(f"{sso.url}/api/me").status == 200
        # One POST was sent, for the login — and a POST is still not a scan's to send.
        assert [r for r in sso.requests if r[1] == "POST"] == [("app", "POST", "/api/session")]
        with pytest.raises(NonDestructiveViolation):
            client.request("POST", f"{sso.url}/api/session", body=b"{}")
        # Neither the password nor the token is in what the scan wrote down.
        written = " ".join(f"{r.url} {r.reasons}" for r in client.records)
        assert PASSWORD not in written and session.bearer_token() not in written
        assert "[REDACTED:credential]" in client.masked(session.bearer_token())


def test_a_login_that_offers_a_choice_is_signed_in_to_by_the_password(chromium) -> None:
    """Single sign-on shown first, the password form behind a tab of its own:
    the tab is chosen, and single sign-on is never clicked."""
    with serving() as sso:
        client = _client(sso, _spec(sso, "/signin/choice", "/api/me", USER))
        _prepared(client)
        session = client.auth
        assert session.verified and session.bearer_token() in sso.tokens
        assert [s.split(" at ")[0] for s in session.browser_steps] == [
            'chose "Credentials" to show the sign-in form',
            "typed the user name, password and sent the form",
        ]
        assert not [r for r in sso.requests if r[2].startswith("/sso/")]
        assert [r for r in sso.requests if r[1] == "POST"] == [("app", "POST", "/api/session")]


def _links(rendered) -> set[str]:
    from urllib.parse import urlsplit

    return {urlsplit(u).path for u in rendered.links}


def _renderer(client: ScopedHttpClient, sso: Sso) -> render.Renderer:
    browser = render.Renderer(client, sso.url + "/", user_agent="RiftScope-test/1.0")
    try:
        browser.start()
    except render.RenderUnavailable as e:
        pytest.skip(f"no browser here: {e}")
    return browser


def test_the_scans_browser_is_given_what_the_login_left_in_the_pages_storage(chromium) -> None:
    """The workspace looks in the page's storage first. A browser that was
    not handed what the sign-in left there is shown the way to the sign-in,
    and the crawl finds nothing behind it."""
    with serving() as sso:
        client = _client(sso, _spec(sso, "/signin", "/api/me", USER))
        _prepared(client)
        session = client.auth
        token = session.bearer_token()
        assert session.storage() == {"local": [["token", token]], "session": []}
        assert "1 entry of the page's storage was kept for the scan's browser" in (
            session.login_detail
        )
        browser = _renderer(client, sso)
        try:
            shown = browser.render(f"{sso.url}/app")
            assert shown is not None and not shown.error
            assert {"/app/settings", "/app/invoices"} <= _links(shown)
            assert "/signin" not in _links(shown)
            # A page that renewed its token keeps the one it has: an entry is
            # given only where the page holds none.
            browser.render(f"{sso.url}/storage/renew")
            again = browser.render(f"{sso.url}/storage/show")
            assert "/seen/renewed-by-the-page-0123456789/none" in _links(again)
        finally:
            browser.close()
        # What is kept is a session as a cookie is: masked wherever the scan writes.
        assert token not in client.masked(f"localStorage token={token}")
        assert token not in " ".join(f"{r.url} {r.reasons}" for r in client.records)
        # Nothing but GETs after the login's one POST.
        assert [r for r in sso.requests if r[1] == "POST"] == [("app", "POST", "/api/session")]


def test_without_the_storage_the_same_page_is_signed_out(chromium) -> None:
    """The control: the same browser, the same session, the storage withheld."""
    with serving() as sso:
        client = _client(sso, _spec(sso, "/signin", "/api/me", USER))
        _prepared(client)
        client.auth._storage = {"local": {}, "session": {}}
        browser = _renderer(client, sso)
        try:
            shown = browser.render(f"{sso.url}/app")
            assert shown is not None
            assert "/signin" in _links(shown) and "/app/settings" not in _links(shown)
        finally:
            browser.close()


def test_a_new_sign_in_replaces_what_the_browser_was_given(chromium) -> None:
    with serving() as sso:
        client = _client(sso, _spec(sso, "/signin", "/api/me", USER))
        _prepared(client)
        session = client.auth
        first = session.bearer_token()
        browser = _renderer(client, sso)
        try:
            shown = browser.render(f"{sso.url}/storage/show")
            assert f"/seen/{first}/none" in _links(shown)
            # The scan signs in again (its session was lost): a new token.
            session.login(client._login_send)
            second = session.bearer_token()
            assert second != first and session.storage()["local"] == [["token", second]]
            shown = browser.render(f"{sso.url}/storage/show")
            assert f"/seen/{second}/none" in _links(shown)
        finally:
            browser.close()


def test_single_sign_on_leaves_nothing_of_the_other_hosts_storage(chromium) -> None:
    """The identity provider keeps something in its own page's storage. The
    login ends on the target's page, and only that page's storage is read."""
    with serving() as sso:
        spec = _spec(
            sso,
            "/sso/start",
            "/portal",
            f"Portal of {USER}",
            sign_in_hosts=[f"localhost:{sso.idp_port}"],
        )
        client = _client(sso, spec)
        _prepared(client)
        assert client.auth.verified
        assert client.auth.storage() == {"local": [], "session": []}
        assert "storage" not in client.auth.login_detail


def test_a_one_time_code_is_typed_where_the_page_asks_for_one(chromium) -> None:
    with serving(Sso(asks_code=True)) as sso:
        spec = _spec(sso, "/signin", "/api/me", USER, totp_field="code")
        client = _client(sso, spec)
        session = client.auth
        now = 1_800_000_000.0
        session.clock = lambda: now
        sso.code = totp.code(TOTP_SECRET, now, 6)
        _prepared(client)
        assert session.verified
        assert session.browser_steps[-1].startswith("typed the one-time code and sent the form")
        assert sso.code not in " ".join(session.browser_steps)


def test_single_sign_on_reaches_its_host_for_the_login_and_for_nothing_else(chromium) -> None:
    with serving() as sso:
        # Not named: the browser is not let out of the target, and says where
        # the login tried to go.
        client = _client(sso, _spec(sso, "/sso/start", "/portal", "Portal of"))
        with pytest.raises(AuthError) as refused:
            _prepared(client)
        assert "localhost, which is not the target and not one of its sign-in hosts" in str(
            refused.value
        )
        assert not [r for r in sso.requests if r[0] == "idp"]

        spec = _spec(
            sso, "/sso/start", "/portal", "Portal of", sign_in_hosts=[f"localhost:{sso.idp_port}"]
        )
        client = _client(sso, spec, port_bound=True)
        _prepared(client)
        session = client.auth
        assert session.verified and session.cookies()["sid"] in sso.sessions
        assert "Portal of" in client.get(f"{sso.url}/portal").text
        # The password went to the identity provider, once, and nowhere else.
        assert [(r[0], r[1]) for r in sso.requests if r[1] == "POST"] == [("idp", "POST")]
        assert sum(parse_qs(body).get("password") == [PASSWORD] for body in sso.bodies) == 1
        # What the scan wrote down of the exchange has no code and no password.
        at_idp = [r for r in client.records if "localhost" in r.url]
        assert at_idp and all("?" not in r.url for r in at_idp)
        assert not any("code=" in r.url for r in client.records)
        # Signed in, the scan cannot reach the sign-in host any more.
        with pytest.raises(EgressDenied):
            client.get(f"{sso.idp}/authorize")


def test_a_recorded_login_is_repeated_with_the_logins_own_secrets(chromium) -> None:
    with serving() as sso:
        recording = {
            "title": "sign in",
            "steps": [
                {"type": "setViewport", "width": 1280, "height": 720},
                {"type": "navigate", "url": f"{sso.url}/signin"},
                {"type": "click", "selectors": [["aria/E-mail"], ["#email"]]},
                {"type": "change", "selectors": [["#email"]], "value": "someone@else.test"},
                {"type": "keyDown", "key": "Enter"},
                {"type": "keyUp", "key": "Enter"},
                {"type": "waitForElement", "selectors": [["#password"]]},
                {"type": "change", "selectors": [["#password"]], "value": "what-was-typed"},
                {"type": "keyDown", "key": "Enter"},
                {"type": "keyUp", "key": "Enter"},
            ],
        }
        steps = login_steps.from_recording(json.dumps(recording), frozenset({"127.0.0.1"}))
        assert "what-was-typed" not in json.dumps(steps) and "someone@else" not in json.dumps(steps)
        client = _client(sso, _spec(sso, "/signin", "/api/me", USER, steps=steps))
        _prepared(client)
        assert client.auth.verified and client.auth.bearer_token() in sso.tokens
        assert len(client.auth.browser_steps) == len(steps)


# ── without one ──────────────────────────────────────────────────────────────


def test_what_a_browser_is_given_becomes_the_session_and_nothing_given_is_said() -> None:
    with serving() as sso:
        sid = "s" * 24
        sso.sessions.add(sid)
        spec = _spec(sso, "/sso/start", "/portal", "Portal of", totp_field="code")
        client = _client(sso, spec)
        asked: list[str] = []

        def given(_spec, code: str) -> dict:
            asked.append(code)
            return {
                "steps": [{"did": "typed the user name, password and pressed Enter", "at": "x"}],
                "cookies": [
                    {"name": "sid", "value": sid, "sameSite": "Lax"},
                    {"name": "bad\r\nname", "value": "x"},
                ],
                "authorization": "",
                "refused_hosts": [],
            }

        session = client.auth
        session.browser_sign_in = given
        session.login(client._login_send)
        assert session.verified and session.cookies() == {"sid": sid}
        assert len(asked[0]) == 6 and asked[0].isdigit()  # the code of the moment
        assert session.spec.signs_in and not session.spec.is_form

        # Lost, it is signed in to again — as a form login is.
        assert session.is_logged_out(401, {}, f"{sso.url}/portal")

        for nothing, said in (
            ({"cookies": [], "authorization": "", "steps": []}, "was given no session"),
            ({"error": "no password field was shown"}, "no password field was shown"),
            (None, "did not get through the login page"),
        ):
            session.browser_sign_in = lambda _s, _c, got=nothing: got
            with pytest.raises(AuthError, match=said):
                session.login(client._login_send)
        session.browser_sign_in = None
        with pytest.raises(AuthError, match="there is none here"):
            session.login(client._login_send)


def test_what_a_browser_hands_over_of_storage_is_bounded_and_masked() -> None:
    from app.scanning import auth

    session = AuthSession(
        build_auth_spec(
            kind=TargetAuthKind.BROWSER,
            config={"login_url": "http://127.0.0.1:9/signin", "username": USER},
            secret={"password": PASSWORD},
        ),
        "http://127.0.0.1:9",
    )
    saved = json.dumps(
        {
            "access": "eyJhbGciOiJIUzI1NiJ9.e30.abcdefghijklmnop",
            "user": {"name": "Ada Lovelace", "ids": ["refresh-0123456789abcdef"]},
        }
    )
    session._take_storage(
        {
            "local": [
                ["session", saved],
                ["theme", "dark"],
                ["too-long", "x" * (auth.MAX_STORAGE_VALUE + 1)],
                ["k" * (auth.MAX_STORAGE_KEY + 1), "v"],
                ["", "no key"],
                ["not", "a", "pair"],
                "nor this",
                [1, 2],
            ],
            "session": [[f"s{i}", f"value-{i}"] for i in range(60)],
            "left": 2,
            "indexed": 1,
            "elsewhere": True,
        }
    )
    held = session.storage()
    assert len(held["local"]) + len(held["session"]) == auth.MAX_STORAGE_ENTRIES
    assert ["theme", "dark"] in held["local"] and len(held["local"]) == 2
    # 2 the browser left, the long value, the long key, the empty key, and
    # the 22 session entries past the fortieth.
    assert "27 more were over the limits and left" in session.storage_note
    assert "not the target's own" in session.storage_note
    assert "IndexedDB" in session.storage_note
    assert session.storage_version == 1
    # The whole of it stays under the total, however much is handed over.
    session._take_storage({"local": [[f"k{i}", "y" * 16000] for i in range(40)]})
    total = sum(len(k) + len(v) for kind in session._storage.values() for k, v in kind.items())
    assert total <= auth.MAX_STORAGE_TOTAL + 16000  # (with what the first call kept)
    # A saved session is masked whole, and each token in it by itself; a
    # name, a sentence and a word too short to be a session are not.
    scrub = session.scrubber()
    assert "eyJhbGciOiJIUzI1NiJ9" not in scrub(
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.abcdefghijklmnop"
    )
    assert "refresh-0123456789abcdef" not in scrub("id=refresh-0123456789abcdef")
    assert scrub("Ada Lovelace prefers dark") == "Ada Lovelace prefers dark"
    assert auth._storage_secrets("two words") == []
    assert auth._storage_secrets("{not-json") == ["{not-json"]


def test_a_sign_in_request_is_vetted_as_the_logins_and_only_while_signing_in() -> None:
    with serving() as sso:
        client = _client(sso, port_bound=True)
        hosts = frozenset({f"localhost:{sso.idp_port}"})
        # The target itself: any method — signing in is authorized.
        url, _headers, logged = client.admit_login("POST", f"{sso.url}/api/session?next=/x")
        assert url.endswith("?next=/x") and logged == f"{sso.url}/api/session"
        # A sign-in host: only when the login names it.
        with pytest.raises(EgressDenied):
            client.admit_login("GET", f"{sso.idp}/authorize")
        client.admit_login("POST", f"{sso.idp}/authorize?return=x", hosts)
        with pytest.raises(EgressDenied):
            client.admit_login("GET", "http://elsewhere.example.net/", hosts)
        # A rendered page's request is held as before: no POST, no other host.
        with pytest.raises(NonDestructiveViolation):
            client.admit("POST", f"{sso.url}/api/session")
        with pytest.raises(EgressDenied):
            client.admit("GET", f"{sso.idp}/authorize")
        assert client.ctx.allowed_hosts == frozenset({"127.0.0.1"})  # the scan's scope: unchanged
        wider = client.login_context(hosts)
        assert wider.allowed_hosts == {"127.0.0.1", "localhost"}
        assert wider.allowed_ports == {sso.port, sso.idp_port, 443}


def test_sign_in_hosts_are_named_exactly() -> None:
    assert sign_in_hosts([" Login.Example.com. ", "login.example.com", "", "sso.test:8443"]) == (
        "login.example.com",
        "sso.test:8443",
    )
    for bad in (
        "*.example.com",
        "https://login.example.com",
        "login.example.com/path",
        "a b",
        "h:0",
    ):
        with pytest.raises(ValueError, match="not a host name"):
            sign_in_hosts([bad])
    with pytest.raises(ValueError, match="at most 5"):
        sign_in_hosts([f"h{n}.example.com" for n in range(6)])


def test_a_recording_is_reduced_to_plain_steps_and_what_was_typed_is_not_kept() -> None:
    hosts = frozenset({"shop.example.test", "login.example.com"})

    def recording(*steps: dict) -> str:
        return json.dumps({"title": "login", "steps": list(steps)})

    start = {"type": "navigate", "url": "https://shop.example.test/login"}
    typed = [
        {"type": "change", "selectors": [["aria/Workspace"], ["#tenant"]], "value": "acme"},
        {"type": "change", "selectors": [["xpath///input[1]"], ["#u"]], "value": "ada"},
        {"type": "change", "selectors": [["aria/Password"], ["#f2"]], "value": "hunter2"},
        {"type": "change", "selectors": [["#otp-input"]], "value": "123456"},
    ]
    steps = login_steps.from_recording(
        recording(
            start, {"type": "scroll", "x": 0, "y": 10}, *typed, {"type": "keyDown", "key": "a"}
        ),
        hosts,
        username="ada",
        password="hunter2",
    )
    assert [s["type"] for s in steps] == ["navigate", "change", "change", "change", "change"]
    assert [s.get("value") for s in steps[1:]] == [
        "acme",  # not a secret: kept
        login_steps.USERNAME,  # equal to the user name the login is set up with
        login_steps.PASSWORD,  # named for a password
        login_steps.CODE,
    ]
    assert steps[2]["selector"] == "#u" and "hunter2" not in json.dumps(steps)
    assert login_steps.stored({"steps": [*steps, {"type": "customStep"}, "x"]}) == steps

    for step, said in (
        ({"type": "customStep", "name": "x"}, "never one that runs script"),
        ({"type": "waitForExpression", "expression": "fetch('/x')"}, "never one that runs script"),
        ({"type": "navigate", "url": "https://evil.example.net/"}, "neither the target"),
        ({"type": "click", "selectors": [["aria/Sign in"], ["xpath///button"]]}, "CSS selector"),
    ):
        with pytest.raises(login_steps.RecordingRefused, match=said):
            login_steps.from_recording(recording(start, *typed, step), hosts)
    with pytest.raises(login_steps.RecordingRefused, match="types a password"):
        login_steps.from_recording(recording(start, typed[0]), hosts)
    with pytest.raises(login_steps.RecordingRefused, match="not JSON"):
        login_steps.from_recording("{", hosts)


# ── set up through the API, and used by a scan ───────────────────────────────


def _recording_text(sso: Sso) -> str:
    return json.dumps(
        {
            "steps": [
                {"type": "navigate", "url": f"{sso.url}/signin"},
                {"type": "change", "selectors": [["#email"]], "value": USER},
                {"type": "keyDown", "key": "Enter"},
                {"type": "waitForElement", "selectors": [["#password"]]},
                {"type": "change", "selectors": [["#password"]], "value": PASSWORD},
                {"type": "keyDown", "key": "Enter"},
            ]
        }
    )


def test_a_browser_login_is_stored_without_what_was_typed_and_its_hosts_are_audited(
    client, db, make_user, login, make_project, name_sign_in_hosts
) -> None:
    from app.models import AuditLog
    from app.rbac import Role
    from tests.test_auth_scan import _ready_target

    with serving() as sso:
        target = _ready_target(db, make_project, sso.port)
        # The record names the hosts first (tests/test_sign_in_hosts.py).
        name_sign_in_hosts(target.project, "login.example.com", "sso.example.com")
        login(make_user(Role.ADMIN, email="admin@example.test"))
        body = {
            "kind": "browser",
            "login_url": f"{sso.url}/signin",
            "username": USER,
            "secret": PASSWORD,
            "logged_in_url": f"{sso.url}/api/me",
            "logged_in_contains": USER,
            "sign_in_hosts": ["Login.Example.com", "sso.example.com:8443"],
            "recorded_login": _recording_text(sso),
        }
        r = client.put(f"/api/targets/{target.id}/auth", json=body)
        assert r.status_code == 200, r.text
        stored = r.json()
        assert stored["kind"] == "browser" and stored["secret_set"] is True
        assert stored["config"]["sign_in_hosts"] == ["login.example.com", "sso.example.com:8443"]
        steps = stored["config"]["steps"]
        assert [s.get("value") for s in steps if s["type"] == "change"] == [
            "{{username}}",
            "{{password}}",
        ]
        assert PASSWORD not in r.text
        entry = (
            db.query(AuditLog)
            .filter(AuditLog.action == "target.auth.update")
            .order_by(AuditLog.created_at.desc())
            .first()
        )
        assert entry.details["sign_in_hosts"] == ["login.example.com", "sso.example.com:8443"]
        assert PASSWORD not in json.dumps(entry.details)

        # An edit that sends no recording keeps the steps; an empty one removes them.
        del body["recorded_login"], body["secret"]
        r = client.put(f"/api/targets/{target.id}/auth", json=body)
        assert r.status_code == 200 and len(r.json()["config"]["steps"]) == len(steps)
        r = client.put(f"/api/targets/{target.id}/auth", json={**body, "recorded_login": ""})
        assert r.status_code == 200 and "steps" not in r.json()["config"]

        # What is refused, and why.
        for change, said in (
            ({"sign_in_hosts": ["*.example.com"]}, "not a host name"),
            (
                {"recorded_login": json.dumps({"steps": [{"type": "customStep"}]})},
                "never one that runs script",
            ),
            ({"login_url": ""}, "a login URL is required"),
        ):
            r = client.put(f"/api/targets/{target.id}/auth", json={**body, **change})
            assert r.status_code == 422 and said in r.text, r.text

        # The plan of a scan says how it signs in, and where its browser may go.
        r = client.post(f"/api/targets/{target.id}/scans", json={"checks": ["security_headers"]})
        assert r.status_code == 201, r.text
        notes = " ".join(r.json()["plan"]["notes"])
        assert "the scan signs in with a browser inside the scanner" in notes
        assert "login.example.com, sso.example.com:8443" in notes


def test_test_login_says_what_the_browser_did(
    client, db, make_user, login, make_project, chromium
) -> None:
    from app.rbac import Role
    from tests.test_auth_scan import _ready_target

    with serving() as sso:
        target = _ready_target(db, make_project, sso.port)
        login(make_user(Role.ADMIN, email="admin@example.test"))
        body = {
            "kind": "browser",
            "login_url": f"http://localhost:{sso.port}/signin",
            "username": USER,
            "secret": PASSWORD,
            "logged_in_url": f"http://localhost:{sso.port}/api/me",
            "logged_in_contains": USER,
        }
        r = client.post(f"/api/targets/{target.id}/auth/test", json=body)
        assert r.status_code == 200, r.text
        out = r.json()
        if not out["ok"] and "did not start" in out["detail"]:
            pytest.skip(f"no browser here: {out['detail']}")
        assert out["ok"] is True, out
        assert "signed in with a browser (2 step(s))" in out["detail"]
        assert "1. typed the user name and sent the form at" in out["detail"]
        assert PASSWORD not in out["detail"]
        # The wrong password: the browser gets no session, and the test says so.
        r = client.post(f"/api/targets/{target.id}/auth/test", json={**body, "secret": "wrong"})
        assert r.json()["ok"] is False and "was given no session" in r.json()["detail"]


def test_a_scan_of_a_target_with_a_browser_login_runs_signed_in(
    client, db, make_user, login, make_project, chromium
) -> None:
    import time

    from app.rbac import Role
    from tests.test_auth_scan import _ready_target

    with serving() as sso:
        target = _ready_target(db, make_project, sso.port)
        login(make_user(Role.ADMIN, email="admin@example.test"))
        base = f"http://localhost:{sso.port}"
        r = client.put(
            f"/api/targets/{target.id}/auth",
            json={
                "kind": "browser",
                "login_url": f"{base}/signin",
                "username": USER,
                "secret": PASSWORD,
                "logged_in_url": f"{base}/api/me",
                "logged_in_contains": USER,
            },
        )
        assert r.status_code == 200, r.text
        r = client.post(
            f"/api/targets/{target.id}/scans",
            json={"checks": ["security_headers"], "rate_per_second": 50},
        )
        assert r.status_code == 201, r.text
        scan = r.json()
        assert "signs in with a browser" in " ".join(scan["plan"]["notes"])
        assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        deadline = time.time() + 120
        while time.time() < deadline:
            done = client.get(f"/api/scans/{scan['id']}").json()
            if done["status"] in ("completed", "failed", "killed", "blocked", "cancelled"):
                break
            time.sleep(0.2)
        if done["status"] == "failed" and "did not start" in json.dumps(done):
            pytest.skip("no browser here")
        assert done["status"] == "completed", done
        assert done["partial_reason"] == "", done
        ran = done["engines"]["security_headers"]
        assert ran["authenticated"] is True and ran.get("session_state") == "verified", ran
        # Signed in by the browser, and nothing of the login in what is shown.
        assert [r for r in sso.requests if r[1] == "POST"] == [("app", "POST", "/api/session")]
        log = client.get(f"/api/scans/{scan['id']}/requests").text
        assert PASSWORD not in log and not any(token in log for token in sso.tokens)
