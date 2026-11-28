"""A sign-in that needs a person once: the run waits for a code, a person
types it on the scan's page, and the login goes on.

The stand-in signs in with a password on one page and a code on the next,
and "sends" the code when the password is taken — as an application sends one
by SMS. A test that plays the person reads it there.
"""

from __future__ import annotations

import logging
import os
import secrets
import threading
import time
import uuid
from urllib.parse import parse_qs

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.config import get_settings
from app.db import get_sessionmaker
from app.enums import ScanStatus, TargetAuthKind
from app.main import create_app
from app.models import AuditLog, Scan, ScanCodeOffer, ScanRequest
from app.rbac import Role
from app.scanning import code_wait, dispatch, render, runner, totp, transport
from app.scanning.auth import AuthError, AuthSession, build_auth_spec
from app.scanning.transport import ScanHalted, TimeLimitReached

from .sign_in_standins import Answer, Asked, Standin, client, context
from .test_auth_scan import _ready_target

PASSWORD = "correct-horse-battery"


@pytest.fixture(autouse=True)
def _no_outbound_proxy(monkeypatch) -> None:
    monkeypatch.setattr(transport, "_outbound_proxy_applies", lambda url: False)


def _cookies(asked: Asked) -> dict[str, str]:
    pairs = (c.strip().partition("=") for c in asked.headers.get("cookie", "").split(";"))
    return {name: value for name, _eq, value in pairs if name}


_HTML = {"Content-Type": "text/html; charset=utf-8"}


class CodeBySms:
    """Signs in with a user name and a password, then a code on a page of
    its own. The code is made when the password is taken (``sent``, newest
    last) and is good once. ``/home`` is for whoever is signed in."""

    def __init__(self) -> None:
        self.sent: list[str] = []
        self._pending: dict[str, str] = {}
        self.sessions: set[str] = set()
        self.codes_tried: list[str] = []

    def _login_page(self) -> Answer:
        return (
            200,
            _HTML,
            '<html><body><form method="post" action="/login">'
            '<input name="username" autocomplete="username">'
            '<input name="password" type="password">'
            "<button type=submit>Sign in</button></form></body></html>",
        )

    def _code_page(self) -> Answer:
        return (
            200,
            _HTML,
            '<html><body><p>We sent you a code.</p><form method="post" action="/code">'
            '<input name="otp" autocomplete="one-time-code" inputmode="numeric">'
            "<button type=submit>Continue</button></form></body></html>",
        )

    def __call__(self, asked: Asked) -> Answer:
        held = _cookies(asked)
        path = asked.path.partition("?")[0]
        if path == "/login" and asked.method == "POST":
            fields = {k: v[0] for k, v in parse_qs(asked.body.decode()).items()}
            if fields.get("username") != "mira" or fields.get("password") != PASSWORD:
                return self._login_page()
            ticket = secrets.token_hex(8)
            self._pending[ticket] = f"{secrets.randbelow(900000) + 100000}"
            self.sent.append(self._pending[ticket])
            return 302, {"Location": "/code", "Set-Cookie": f"pre={ticket}; Path=/"}, ""
        if path == "/login":
            return self._login_page()
        if path == "/code" and asked.method == "POST":
            fields = {k: v[0] for k, v in parse_qs(asked.body.decode()).items()}
            self.codes_tried.append(fields.get("otp", ""))
            expected = self._pending.get(held.get("pre", ""))
            if expected is None or fields.get("otp") != expected:
                return self._code_page()
            del self._pending[held["pre"]]
            sid = "s-" + secrets.token_hex(12)
            self.sessions.add(sid)
            return 302, {"Location": "/home", "Set-Cookie": f"sid={sid}; Path=/"}, ""
        if path == "/code":
            return (
                self._code_page()
                if held.get("pre") in self._pending
                else (302, {"Location": "/login"}, "")
            )
        if path == "/home":
            if held.get("sid") in self.sessions:
                return 200, _HTML, "<html><body>Welcome mira</body></html>"
            return 302, {"Location": "/login"}, ""
        if path == "/":
            return 200, _HTML, '<html><body><a href="/home">home</a></body></html>'
        return 404, _HTML, "not here"


@pytest.fixture
def sms():
    standin = Standin(CodeBySms())
    standin.app = standin.handler  # type: ignore[attr-defined]
    try:
        yield standin
    finally:
        standin.stop()


def _form_config(base: str, **more) -> dict:
    return {
        "login_url": f"{base}/login",
        "username": "mira",
        "logged_in_url": f"{base}/home",
        "logged_in_contains": "Welcome mira",
        "totp_field": "otp",
        "totp_step": "next",
        "code_source": "person",
        **more,
    }


def _form_session(base: str, **more) -> AuthSession:
    spec = build_auth_spec(
        kind=TargetAuthKind.FORM, config=_form_config(base, **more), secret={"password": PASSWORD}
    )
    return AuthSession(spec, base)


# ── the wait itself ──────────────────────────────────────────────────────────


def test_a_wait_ends_with_the_code_with_a_halt_and_with_the_runs_time_limit() -> None:
    scan = client()
    offered = iter([None, None, "481516"])
    assert scan.wait_for_code(lambda: next(offered), 5.0) == "481516"
    # Nobody types one: the wait is bounded.
    began = time.monotonic()
    assert scan.wait_for_code(lambda: None, 0.6) is None
    assert 0.5 <= time.monotonic() - began < 3.0
    # The kill switch (or a stop of the scan) ends the wait as it ends a request.
    halted = client(halt_check=lambda: True)
    with pytest.raises(ScanHalted):
        halted.wait_for_code(lambda: None, 60.0)
    # …and so does the run's time limit, which goes on running while it waits.
    now = [0.0]
    timed = client(max_seconds=100.0, clock=lambda: now[0])

    def late() -> None:
        now[0] += 60.0

    with pytest.raises(TimeLimitReached):
        timed.wait_for_code(late, 600.0)


def test_a_code_reaches_the_wait_it_was_typed_for_and_no_other() -> None:
    scan_id, other = uuid.uuid4(), uuid.uuid4()
    shown: list[dict] = []
    # Nobody waits: a code offered now is kept nowhere.
    assert code_wait.offer(scan_id, "111111") is False

    def wait(take, seconds):
        assert code_wait.waiting(scan_id)["waiting_as"] == "the scan's own account"
        assert code_wait.offer(other, "999999") is False  # another scan's
        assert take() is None
        assert code_wait.offer(scan_id, "222222") is True
        return take()

    got = code_wait.ask(scan_id, "the scan's own account", wait, 30.0, lambda **s: shown.append(s))
    assert got == "222222"
    assert shown[0]["waiting_for"] == "code" and shown[0]["waiting_until"]
    assert shown[0]["waiting_again"] is False
    assert shown[-1] == {
        "waiting_for": "",
        "waiting_as": "",
        "waiting_until": "",
        "waiting_again": False,
    }
    assert code_wait.waiting(scan_id) is None and code_wait.offer(scan_id, "333333") is False
    # A code typed for one wait is not found by the next.
    code_wait._WAITING[scan_id] = {}
    code_wait.offer(scan_id, "444444")
    assert code_wait.ask(scan_id, "x", lambda take, seconds: take(), 1.0, lambda **s: None) is None
    # Asked again after a code was turned down: the wait says so.
    again: list[dict] = []
    code_wait.ask(
        scan_id, "x", lambda take, seconds: take(), 1.0, lambda **s: again.append(s), again=True
    )
    assert again[0]["waiting_again"] is True and again[-1]["waiting_again"] is False


# ── a form login that asks a person ──────────────────────────────────────────


def test_a_form_login_asks_for_the_code_where_the_login_does_and_goes_on(sms) -> None:
    session = _form_session(sms.base)
    scan = client(session)
    asked: list[str] = []

    def person(label: str, again: bool) -> str:
        asked.append(label)
        # The password was taken before anybody was asked: the code is out.
        assert len(sms.app.sent) == 1 and sms.paths()[-1] == "/code"
        return sms.app.sent[-1]

    scan.code_from_person = person
    scan.prepare()
    assert asked == ["the scan's own account"] and session.verified
    assert scan.get(sms.url("/home")).text.endswith("Welcome mira</body></html>")
    # The code is in no line of the request log, and is not kept: it was
    # masked while the login ran, and dropped with it.
    code = sms.app.sent[-1]
    assert all(code not in f"{r.url} {r.reasons}" for r in scan.records)
    assert code not in session.secret_values() and session._typed == []


def test_while_the_login_runs_the_code_is_masked(sms) -> None:
    """A login sent with GET carries its fields in the address: the code a
    person typed is masked there like the password."""
    seen: list[str] = []

    def handler(asked: Asked) -> Answer:
        seen.append(asked.path)
        if asked.path.startswith("/login?"):
            return 200, {"Set-Cookie": "sid=s-0123456789abcdef; Path=/"}, "ok"
        return 200, {}, "Welcome mira"

    sms.handler = handler
    session = _form_session(
        sms.base, login_method="GET", totp_step="with_password", prefetch_login=False
    )
    scan = client(session)
    scan.code_from_person = lambda label, again: "839201"
    scan.prepare()
    assert any("otp=839201" in path for path in seen)
    logged = " ".join(r.url for r in scan.records)
    assert "839201" not in logged and PASSWORD not in logged
    assert "otp=%5BREDACTED%3Acredential%5D" in logged or "[REDACTED:credential]" in logged


def test_with_nobody_to_ask_or_nobody_there_the_sign_in_fails_as_a_refused_one(sms) -> None:
    scan = client(_form_session(sms.base))
    with pytest.raises(AuthError, match="nobody can be asked for one here"):
        scan.prepare()  # (a test login, a retest: nothing that can be waited on)
    waited = client(_form_session(sms.base))
    waited.code_from_person = lambda label, again: None  # the wait ran out
    with pytest.raises(AuthError, match="none was entered in time"):
        waited.prepare()
    wrong = client(_form_session(sms.base))
    wrong.code_from_person = lambda label, again: "000000"
    with pytest.raises(AuthError, match="one-time code was not accepted"):
        wrong.prepare()
    odd = client(_form_session(sms.base))
    odd.code_from_person = lambda label, again: "<script>"
    with pytest.raises(AuthError, match="is not a code"):
        odd.prepare()
    assert "<script>" not in sms.app.codes_tried


def test_a_mistyped_code_is_asked_for_again_and_the_person_is_told(sms) -> None:
    """A person may mistype a code. Where the page asks for it again they are
    asked again, told that the last one was turned down, and the next code
    goes into the page as it is shown then — up to three codes."""
    session = _form_session(sms.base)
    scan = client(session)
    asked: list[tuple[str, bool]] = []

    def person(label: str, again: bool) -> str:
        asked.append((label, again))
        # A slip of the finger first, then the code as it was sent.
        return "000000" if len(asked) == 1 else sms.app.sent[-1]

    scan.code_from_person = person
    scan.prepare()
    assert asked == [("the scan's own account", False), ("the scan's own account", True)]
    assert session.verified and sms.app.codes_tried == ["000000", sms.app.sent[-1]]
    # The password was sent once: the second code answered the page that asked again.
    assert len(sms.app.sent) == 1 and session._typed == []
    assert scan.get(sms.url("/home")).status == 200
    # Three codes turned down: the sign-in fails and says so, and nobody is
    # asked a fourth time. There is no secret or clock to blame.
    turned_down: list[bool] = []
    wrong = client(_form_session(sms.base))
    wrong.code_from_person = lambda label, again: turned_down.append(again) or "000000"
    with pytest.raises(AuthError, match="after each of the 3 codes that were typed") as failed:
        wrong.prepare()
    assert turned_down == [False, True, True]
    assert "clock" not in str(failed.value)


def test_a_computed_code_that_is_turned_down_is_sent_once(sms) -> None:
    """Twin: a code computed from a secret is not sent again where the page
    asks for it again (the next would be computed alike), and nobody is asked."""
    config = _form_config(sms.base)
    del config["code_source"]
    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config=config,
        secret={"password": PASSWORD, "totp_secret": "JBSWY3DPEHPK3PXP"},
    )
    scan = client(AuthSession(spec, sms.base))
    scan.code_from_person = lambda label, again: pytest.fail("nobody is asked")
    with pytest.raises(AuthError, match="machine's clock is right"):
        scan.prepare()
    assert len(sms.app.codes_tried) == 1


def test_a_login_with_an_authenticator_secret_asks_nobody() -> None:
    """Twin: the same shape of login with a secret on file computes its code."""
    secret = "JBSWY3DPEHPK3PXP"
    taken: list[str] = []

    def handler(asked: Asked) -> Answer:
        if asked.path == "/code" and asked.method == "POST":
            taken.append(parse_qs(asked.body.decode())["otp"][0])
            return 302, {"Location": "/home", "Set-Cookie": "sid=s-0123456789abcdef; Path=/"}, ""
        if asked.path == "/login" and asked.method == "POST":
            return 200, _HTML, '<form method="post" action="/code"><input name="otp"></form>'
        if asked.path == "/login":
            return CodeBySms()._login_page()
        return 200, _HTML, "Welcome mira"

    standin = Standin(handler)
    try:
        config = _form_config(standin.base)
        del config["code_source"]
        spec = build_auth_spec(
            kind=TargetAuthKind.FORM,
            config=config,
            secret={"password": PASSWORD, "totp_secret": secret},
        )
        scan = client(AuthSession(spec, standin.base))
        scan.code_from_person = lambda label, again: pytest.fail("nobody is asked")
        scan.prepare()
        assert taken == [totp.code(secret, time.time())] or len(taken) == 1
    finally:
        standin.stop()


def test_a_session_a_check_opens_beside_the_run_does_not_wait_for_a_person(sms) -> None:
    scan = client(_form_session(sms.base))
    scan.code_from_person = lambda label, again: sms.app.sent[-1]
    scan.prepare()
    asked: list[str] = []
    scan.code_from_person = lambda label, again: asked.append(label) or sms.app.sent[-1]
    beside = _form_session(sms.base)
    with pytest.raises(AuthError, match="nobody can be asked"):
        scan.sign_in(beside, "mira (signing in again)")
    assert asked == []
    # A further account of the run is asked for, by its label.
    account = _form_session(sms.base)
    scan.sign_in(account, "auditor", may_ask=True)
    assert asked == ["auditor"] and account.verified
    # …and the checks that sign an account in again leave such an account out.
    from app.scanning import session_checks, signin_tests
    from app.scanning.access_matrix import Account

    accounts = [Account("auditor", 10, account, name="mira")]
    assert session_checks._spare(accounts) is None
    assert signin_tests._form_accounts(accounts) == []
    assert not account.spec.signs_in_unattended
    # The session check says why it opened no second session, and asks nobody.
    limits: list[str] = []
    before, sent_before = len(sms.asked), len(sms.app.sent)
    list(session_checks.check(scan, sms.base, accounts, limits=limits))
    assert any("needs a code a person types" in said for said in limits)
    assert asked == ["auditor"] and len(sms.app.sent) == sent_before
    assert not [a for a in sms.asked[before:] if a.method == "POST"]


def test_what_a_login_that_asks_a_person_must_say(sms) -> None:
    with pytest.raises(ValueError, match="name the field the code a person types goes in"):
        build_auth_spec(
            kind=TargetAuthKind.FORM,
            config={"login_url": f"{sms.base}/login", "code_source": "person"},
            secret={"password": PASSWORD},
        )
    with pytest.raises(ValueError, match="authenticator secret or from a person"):
        build_auth_spec(
            kind=TargetAuthKind.FORM,
            config=_form_config(sms.base, code_source="sms"),
            secret={"password": PASSWORD},
        )
    spec = build_auth_spec(
        kind=TargetAuthKind.FORM, config=_form_config(sms.base), secret={"password": PASSWORD}
    )
    assert spec.code_from_person and not spec.totp_secret and spec.login_steps == 2


# ── a browser login that asks a person ───────────────────────────────────────


@pytest.fixture
def chromium(monkeypatch) -> None:
    if not render.available():
        pytest.skip("Node is not installed: the browser login is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)


def _browser_session(base: str, **config) -> AuthSession:
    spec = build_auth_spec(
        kind=TargetAuthKind.BROWSER,
        config={
            "login_url": f"{base}/login",
            "username": "mira",
            "logged_in_url": f"{base}/home",
            "logged_in_contains": "Welcome mira",
            **config,
        },
        secret={"password": PASSWORD},
    )
    return AuthSession(spec, base)


def _local(standin: Standin) -> str:
    return f"http://127.0.0.1:{standin.port}"


def _prepared(scan) -> None:
    try:
        scan.prepare()
    except AuthError as e:
        if "did not start" in str(e):
            pytest.skip(f"no browser here: {e}")
        raise


def test_the_scans_browser_asks_when_a_page_shows_a_code_field(chromium, sms) -> None:
    base = _local(sms)
    session = _browser_session(base, totp_field="code", code_source="person")
    scan = client(session, ctx=context("127.0.0.1"), timeout=8.0)
    asked: list[str] = []

    def person(label: str, again: bool) -> str:
        asked.append(label)
        time.sleep(0.5)  # a person takes a moment; the page's time is not theirs
        return sms.app.sent[-1]

    scan.code_from_person = person
    _prepared(scan)
    assert asked == ["the scan's own account"] and session.verified
    assert [s.split(" at ")[0] for s in session.browser_steps] == [
        "typed the user name, password and sent the form",
        "typed the one-time code and sent the form",
    ]
    assert sms.app.codes_tried == [sms.app.sent[-1]]
    code = sms.app.sent[-1]
    assert all(code not in f"{r.url} {r.reasons}" for r in scan.records)
    assert scan.get(f"{base}/home").status == 200


def test_the_scans_browser_asks_again_where_the_page_shows_the_field_again(chromium, sms) -> None:
    base = _local(sms)
    session = _browser_session(base, totp_field="code", code_source="person")
    scan = client(session, ctx=context("127.0.0.1"), timeout=8.0)
    asked: list[tuple[str, bool]] = []

    def person(label: str, again: bool) -> str:
        asked.append((label, again))
        return "000000" if len(asked) == 1 else sms.app.sent[-1]

    scan.code_from_person = person
    _prepared(scan)
    assert asked == [("the scan's own account", False), ("the scan's own account", True)]
    assert session.verified and sms.app.codes_tried == ["000000", sms.app.sent[-1]]
    assert [s.split(" at ")[0] for s in session.browser_steps] == [
        "typed the user name, password and sent the form",
        "typed the one-time code and sent the form",
        "typed the one-time code and sent the form",
    ]
    # Three codes turned down: nobody is asked a fourth time, and the login
    # fails saying why, not at the logged-in check.
    turned_down: list[bool] = []
    wrong = client(
        _browser_session(base, totp_field="code", code_source="person"),
        ctx=context("127.0.0.1"),
        timeout=8.0,
    )
    wrong.code_from_person = lambda label, again: turned_down.append(again) or "000000"
    with pytest.raises(AuthError, match="after each of the 3 codes that were typed"):
        _prepared(wrong)
    assert turned_down == [False, True, True]


def test_a_recorded_login_asks_where_the_recording_typed_a_code(chromium, sms) -> None:
    base = _local(sms)
    steps = [
        {"type": "navigate", "url": f"{base}/login"},
        {"type": "change", "selector": 'input[name="username"]', "value": "{{username}}"},
        {"type": "change", "selector": 'input[name="password"]', "value": "{{password}}"},
        {"type": "click", "selector": "button"},
        {"type": "waitForElement", "selector": 'input[name="otp"]'},
        {"type": "change", "selector": 'input[name="otp"]', "value": "{{otp}}"},
        {"type": "click", "selector": "button"},
    ]
    session = _browser_session(base, totp_field="code", code_source="person", steps=steps)
    scan = client(session, ctx=context("127.0.0.1"), timeout=8.0)
    asked: list[int] = []

    def person(label: str, again: bool) -> str:
        asked.append(len(sms.app.sent))  # the code was out when the scan asked
        return sms.app.sent[-1]

    scan.code_from_person = person
    _prepared(scan)
    assert asked == [1] and session.verified
    assert sms.app.codes_tried == [sms.app.sent[-1]]
    # Twin: the same recording, nobody there — the step fails, and says why.
    alone = client(
        _browser_session(base, totp_field="code", code_source="person", steps=steps),
        ctx=context("127.0.0.1"),
        timeout=8.0,
    )
    alone.code_from_person = lambda label, again: None
    with pytest.raises(AuthError, match="none was entered in time"):
        alone.prepare()


def test_a_browser_login_that_was_not_told_to_ask_asks_nobody(chromium, sms) -> None:
    """Twin: without the setting, a page with a code field is not a reason
    to stop a scan and wait for a person. The login fails, as it did."""
    base = _local(sms)
    scan = client(_browser_session(base), ctx=context("127.0.0.1"), timeout=8.0)
    scan.code_from_person = lambda label, again: pytest.fail("nobody is asked")
    with pytest.raises(AuthError) as failed:
        _prepared(scan)
    assert "did not start" not in str(failed.value)
    assert sms.app.codes_tried == []


def test_a_browser_login_nobody_answers_fails_saying_so(chromium, sms) -> None:
    base = _local(sms)
    session = _browser_session(base, totp_field="code", code_source="person")
    scan = client(session, ctx=context("127.0.0.1"), timeout=8.0)
    scan.code_from_person = lambda label, again: None
    with pytest.raises(AuthError, match="none was entered in time"):
        _prepared(scan)
    # …and a halt while it waits ends the run as a halt does anywhere.
    halted = client(
        _browser_session(base, totp_field="code", code_source="person"),
        ctx=context("127.0.0.1"),
        timeout=8.0,
    )

    def stop(label: str, again: bool) -> str:
        raise ScanHalted("Scanning halted")

    halted.code_from_person = stop
    with pytest.raises(ScanHalted):
        halted.prepare()


# ── through a whole scan ─────────────────────────────────────────────────────


def _wait_until(what, seconds: float = 30.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        got = what()
        if got:
            return got
        time.sleep(0.1)
    raise AssertionError("it did not come to that")


def _scan_that_waits(http, target) -> dict:
    r = http.post(f"/api/targets/{target.id}/scans", json={"profile": "quick", "intensity": "safe"})
    assert r.status_code == 201, r.text
    scan = r.json()
    assert any("A PERSON IS NEEDED AT THE SIGN-IN" in n for n in scan["plan"]["notes"])
    assert http.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200

    def waits():
        now = http.get(f"/api/scans/{scan['id']}").json()
        assert now["status"] in ("queued", "approved", "running"), now
        return now if (now.get("progress") or {}).get("waiting_for") == "code" else None

    return _wait_until(waits)


def _target_with_sms_login(http, db, make_project, sms) -> object:
    target = _ready_target(db, make_project, sms.port)
    base = f"http://localhost:{sms.port}"
    r = http.put(
        f"/api/targets/{target.id}/auth",
        json={"kind": "form", "secret": PASSWORD, **_form_config(base)},
    )
    assert r.status_code == 200, r.text
    assert r.json()["config"]["code_source"] == "person"
    return target


def test_a_scan_waits_for_a_code_a_person_types_on_its_page_and_goes_on(
    client, db, make_user, login, make_project, sms, caplog
) -> None:
    caplog.set_level(logging.DEBUG)
    tester = make_user(Role.TESTER, email="tester@example.test")
    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = _target_with_sms_login(client, db, make_project, sms)
    waiting = _scan_that_waits(client, target)
    live = waiting["progress"]
    assert live["waiting_as"] == "the scan's own account" and live["waiting_until"]
    scan_id = waiting["id"]
    # Not a code: refused, and what was typed is not said back.
    bad = client.post(f"/api/scans/{scan_id}/sign-in-code", json={"code": "<b>!!</b>"})
    assert bad.status_code == 422 and "<b>" not in bad.text
    # A tester may run scans: theirs to type. Spaces as people type them.
    login(tester)
    code = sms.app.sent[-1]
    typed = client.post(
        f"/api/scans/{scan_id}/sign-in-code", json={"code": f"{code[:3]} {code[3:]}"}
    )
    assert typed.status_code == 204, typed.text

    def ended():
        now = client.get(f"/api/scans/{scan_id}").json()
        return now if now["status"] not in ("running", "queued", "approved") else None

    done = _wait_until(ended, 60.0)
    assert done["status"] == "completed", done
    assert sms.app.codes_tried == [code]
    # Who entered a code, and for which account — never the code.
    db.expire_all()
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "scan.sign_in_code")).one()
    assert entry.actor_id == tester.id
    assert entry.details == {"account": "the scan's own account"}
    # It is in no row of anything, and in no line of the process log.
    for table in ("audit_log", "scan_requests", "scans", "scan_code_offers", "findings"):
        stored = db.execute(text(f"SELECT coalesce(string_agg(t::text, ' '), '') FROM {table} t"))  # noqa: S608
        assert code not in stored.scalar_one(), table
    assert code not in caplog.text
    assert db.scalars(
        select(ScanRequest.url).where(ScanRequest.scan_id == uuid.UUID(scan_id))
    ).all()
    # Once the scan no longer waits, a code is not taken.
    late = client.post(f"/api/scans/{scan_id}/sign-in-code", json={"code": "123456"})
    assert late.status_code == 409


def test_a_person_who_mistypes_is_told_on_the_scans_page_and_asked_again(
    client, db, make_user, login, make_project, sms
) -> None:
    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = _target_with_sms_login(client, db, make_project, sms)
    waiting = _scan_that_waits(client, target)
    scan_id = waiting["id"]
    assert waiting["progress"]["waiting_again"] is False
    typo = client.post(f"/api/scans/{scan_id}/sign-in-code", json={"code": "000000"})
    assert typo.status_code == 204, typo.text

    def asked_again():
        live = client.get(f"/api/scans/{scan_id}").json().get("progress") or {}
        return live if live.get("waiting_for") == "code" and live.get("waiting_again") else None

    live = _wait_until(asked_again)
    # The account is named as before; that the last code was turned down is
    # said beside it.
    assert live["waiting_as"] == "the scan's own account"
    code = sms.app.sent[-1]
    typed = client.post(f"/api/scans/{scan_id}/sign-in-code", json={"code": code})
    assert typed.status_code == 204, typed.text

    def ended():
        now = client.get(f"/api/scans/{scan_id}").json()
        return now if now["status"] not in ("running", "queued", "approved") else None

    done = _wait_until(ended, 60.0)
    assert done["status"] == "completed", done
    assert sms.app.codes_tried == ["000000", code] and len(sms.app.sent) == 1
    db.expire_all()
    entries = db.scalars(select(AuditLog).where(AuditLog.action == "scan.sign_in_code")).all()
    assert [e.details for e in entries] == [{"account": "the scan's own account"}] * 2


def test_a_wait_nobody_answers_fails_the_scan_as_a_refused_sign_in_does(
    client, db, make_user, login, make_project, sms, monkeypatch
) -> None:
    monkeypatch.setattr(get_settings(), "sign_in_code_wait_seconds", 1.5)
    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = _target_with_sms_login(client, db, make_project, sms)
    r = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "quick", "intensity": "safe"}
    )
    scan_id = r.json()["id"]
    client.post(f"/api/scans/{scan_id}/approve", json={})

    def ended():
        now = client.get(f"/api/scans/{scan_id}").json()
        return now if now["status"] not in ("running", "queued", "approved") else None

    done = _wait_until(ended, 30.0)
    assert done["status"] == "failed"
    assert "authentication failed" in done["error"]
    assert "none was entered in time" in done["error"]
    assert sms.app.codes_tried == []


def test_a_stop_and_the_kill_switch_end_a_scan_that_waits(
    client, db, make_user, login, make_project, sms
) -> None:
    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = _target_with_sms_login(client, db, make_project, sms)
    waiting = _scan_that_waits(client, target)
    began = time.time()
    assert client.post(f"/api/scans/{waiting['id']}/stop").status_code == 200

    def ended():
        now = client.get(f"/api/scans/{waiting['id']}").json()
        return now if now["status"] not in ("running", "queued", "approved") else None

    done = _wait_until(ended, 20.0)
    assert done["status"] in ("cancelled", "killed", "completed", "failed"), done
    assert done["status"] != "completed" and time.time() - began < 15
    assert code_wait.waiting(uuid.UUID(waiting["id"])) is None
    # A scan that is not waiting takes no code.
    again = client.post(f"/api/scans/{waiting['id']}/sign-in-code", json={"code": "123456"})
    assert again.status_code == 409


def test_who_may_type_the_code(
    client, db, make_user, login, make_project, make_target, sms
) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    login(admin)
    target = _target_with_sms_login(client, db, make_project, sms)
    waiting = _scan_that_waits(client, target)
    address = f"/api/scans/{waiting['id']}/sign-in-code"
    try:
        # An API token cannot: a person types a code that was sent to a person.
        token = client.post("/api/tokens", json={"name": "ci"}).json()["token"]
        pipeline = TestClient(create_app())
        pipeline.headers["Authorization"] = f"Bearer {token}"
        refused = pipeline.post(address, json={"code": "123456"})
        assert refused.status_code == 403 and "signed-in person" in refused.json()["detail"]
        # Nor someone who may not run scans.
        login(make_user(Role.CLIENT_VIEWER, email="viewer@example.test"))
        assert client.post(address, json={"code": "123456"}).status_code in (403, 404)
        assert sms.app.codes_tried == []
        assert code_wait._OFFERED == {}
    finally:
        login(admin)
        client.post(f"/api/scans/{waiting['id']}/stop")
        _wait_until(
            lambda: (
                client.get(f"/api/scans/{waiting['id']}").json()["status"]
                not in ("running", "queued", "approved")
            ),
            20.0,
        )


# ── to a run in another process ──────────────────────────────────────────────


def test_a_code_for_a_scan_a_worker_runs_goes_through_the_database_and_is_gone(
    client, db, make_user, login, make_target
) -> None:
    """The API's side and the worker's, one after the other, as they are in
    two processes: the API finds the scan waiting by its published progress,
    leaves the code encrypted, and the worker's next poll hands it to the
    run and deletes the row."""
    from sqlalchemy.dialects.postgresql import insert

    from app.models import ScanLiveProgress

    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = make_target(ready=True)
    r = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "quick", "intensity": "safe"}
    )
    scan_id = uuid.UUID(r.json()["id"])
    row = db.get(Scan, scan_id)
    row.status, row.claimed_by = ScanStatus.RUNNING, "worker:another-host"
    db.execute(
        insert(ScanLiveProgress).values(
            scan_id=scan_id,
            progress={
                "phase": "auth",
                "waiting_for": "code",
                "waiting_as": "the scan's own account",
            },
            updated_at=text("now()"),
        )
    )
    db.commit()
    # The API process is not running it: the code is left for whoever is.
    assert not runner.is_active(scan_id)
    typed = client.post(f"/api/scans/{scan_id}/sign-in-code", json={"code": "730145"})
    assert typed.status_code == 204, typed.text
    db.expire_all()
    left = db.get(ScanCodeOffer, scan_id)
    assert left is not None and b"730145" not in bytes(left.code_enc)
    # Typed again before it was taken: the newer one stands.
    client.post(f"/api/scans/{scan_id}/sign-in-code", json={"code": "730146"})
    # The worker: it runs the scan, which waits; its poll takes the code.
    sm = get_sessionmaker()
    got: list[str | None] = []
    runner._ACTIVE.add(scan_id)
    try:

        def wait(take, seconds):
            assert take() is None
            dispatch.sync_signals(sm)
            return take()

        thread = threading.Thread(
            target=lambda: got.append(
                code_wait.ask(scan_id, "the scan's own account", wait, 30.0, lambda **s: None)
            )
        )
        thread.start()
        thread.join(20)
    finally:
        runner._ACTIVE.discard(scan_id)
        runner._STOP_REQUESTED.discard(scan_id)
    assert got == ["730146"]
    db.expire_all()
    assert db.get(ScanCodeOffer, scan_id) is None


def test_a_code_nobody_took_does_not_stay(db, make_user, make_target, client, login) -> None:
    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = make_target(ready=True)
    r = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "quick", "intensity": "safe"}
    )
    scan_id = uuid.UUID(r.json()["id"])
    code_wait.leave(db, scan_id, "555000")
    db.commit()
    assert code_wait.left(db, scan_id)
    # Not this process's scan, and fresh: left alone.
    assert code_wait.collect(db, []) == 0
    db.commit()
    assert code_wait.left(db, scan_id)
    # Old: deleted, whoever's it was.
    db.execute(text("UPDATE scan_code_offers SET offered_at = now() - interval '20 minutes'"))
    code_wait.collect(db, [])
    db.commit()
    assert not code_wait.left(db, scan_id)
    # …and one for a run that has ended goes with it.
    code_wait.leave(db, scan_id, "555001")
    code_wait.forget(db, scan_id)
    db.commit()
    assert not code_wait.left(db, scan_id)


def test_a_code_left_for_a_scan_whose_executor_was_lost_goes_with_it(
    db, make_project, vuln_server
) -> None:
    """A worker that died leaves its scans to be closed out by another
    process: a code left for one of them goes with it. Twin: a code left for
    a scan whose worker still reports stays for that worker's next poll."""
    from app.scanning import monitor

    from .test_scan_monitor import SM, TIMEOUT, _running_scan, _silence

    dispatch.ExecutorLoop(SM, "worker-dead").poll_once()
    dispatch.ExecutorLoop(SM, "worker-alive").poll_once()
    lost = _running_scan(db, make_project, vuln_server, "worker-dead")
    alive = _running_scan(db, make_project, vuln_server, "worker-alive")
    code_wait.leave(db, lost.id, "246810")
    code_wait.leave(db, alive.id, "135791")
    db.commit()
    _silence("worker-dead", TIMEOUT + 60)
    assert monitor.reap_lost(db, timeout=TIMEOUT, confirm=0) == [lost.id]
    db.commit()
    assert not code_wait.left(db, lost.id)
    assert code_wait.left(db, alive.id)
