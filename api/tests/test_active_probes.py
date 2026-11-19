"""The active probes of a page's known parameters (app/scanning/active_probes.py)
and the callback listener they rest on (app/oast), against scripted targets.

For each thing reported, the neighbouring thing that must not be.
"""

import asyncio
import re
import socket
import threading
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from app.config import get_settings
from app.enums import Confidence, ScanIntensity, ScanProfile, Severity, TestClass
from app.oast import listener as oast_listener
from app.oast import store, tokens
from app.oast.session import OobSession
from app.scanning import active_probes as probes
from app.scanning import wordlists
from app.scanning.checks import CheckContext, run_check
from app.scanning.planner import build_plan, estimate_requests

from .test_scan_checks import HOST, _client

BASE = f"https://{HOST}"


def _q(url: str, name: str) -> str:
    return parse_qs(urlsplit(url).query, keep_blank_values=True).get(name, [""])[0]


def _html(body: str, status: int = 200, **headers):
    return status, {"Content-Type": "text/html; charset=utf-8", **headers}, body


def _run(tc, handler, url, **ctx):
    client = _client(handler)
    return run_check(tc, client, url, CheckContext(**ctx)), client


def _only(found):
    assert len(found) == 1, [f.title for f in found]
    return found[0]


def _probed(client) -> list[str]:
    """The parameter values the check sent, other than the page as it is."""
    return [r.url for r in client.records if "?" in r.url]


# ── Template injection ───────────────────────────────────────────────────────

_EXPRESSION = re.compile(r"\{\{(\d+)\*(\d+)\}\}")


def _evaluating(m, u, h):
    """A page that runs ``name`` through a template engine of the {{ }} kind."""
    name = _EXPRESSION.sub(lambda x: str(int(x.group(1)) * int(x.group(2))), _q(u, "name"))
    return _html(f"<html><p>Hello {name}</p></html>")


def test_a_value_run_as_a_template_expression_is_reported() -> None:
    found, client = _run(TestClass.INJECTION_PROBES, _evaluating, f"{BASE}/greet?name=World")
    f = _only(found)
    assert (f.param, f.cwe, f.severity) == ("name", "CWE-1336", Severity.HIGH)
    assert f.endpoint == "/greet" and f.test_class == "injection_probes"
    assert "{{ … }}" in f.evidence and "the answer holds the product" in f.evidence
    # What was asked is arithmetic, and nothing else.
    sent = [_q(u, "name") for u in _probed(client) if "{{" in _q(u, "name")]
    assert sent and all(re.fullmatch(r"rs[{}$<>%=#\d* ]+", s) for s in sent)


def test_a_value_shown_as_it_was_sent_is_not_a_template() -> None:
    def echoing(m, u, h):
        return _html(f"<html><p>Hello {_q(u, 'name')}</p></html>")

    assert _run(TestClass.INJECTION_PROBES, echoing, f"{BASE}/greet?name=World")[0] == []


# ── Header injection ─────────────────────────────────────────────────────────


def test_a_line_break_that_reaches_the_headers_is_reported() -> None:
    def splitting(m, u, h):
        # A redirect that writes the parameter into Location as it came.
        value = _q(u, "next")
        head, _, injected = value.partition("\r\n")
        extra = {}
        if injected:
            name, _, v = injected.partition(": ")
            extra[name] = v
        return 302, {"Location": f"/{head}", **extra}, ""

    f = _only(_run(TestClass.INJECTION_PROBES, splitting, f"{BASE}/go?next=home")[0])
    assert (f.param, f.cwe, f.severity) == ("next", "CWE-113", Severity.MEDIUM)
    assert "X-Rs-Probe" in f.evidence


def test_an_encoded_line_break_is_not() -> None:
    def encoding(m, u, h):
        return 302, {"Location": "/" + _q(u, "next").replace("\r", "%0D").replace("\n", "%0A")}, ""

    assert _run(TestClass.INJECTION_PROBES, encoding, f"{BASE}/go?next=home")[0] == []


# ── Path traversal ───────────────────────────────────────────────────────────

_PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


def _reading(param: str, file_ending: str = "etc/passwd", body: str = _PASSWD):
    def handler(m, u, h):
        value = _q(u, param)
        if value.endswith(file_ending) and ".." in value:
            return 200, {"Content-Type": "text/plain"}, body
        return 200, {"Content-Type": "text/plain"}, "a readme"

    return handler


def test_a_parameter_that_chooses_the_file_is_reported() -> None:
    found, client = _run(
        TestClass.INJECTION_PROBES, _reading("name"), f"{BASE}/api/file?name=readme.txt"
    )
    f = _only(found)
    assert (f.param, f.cwe, f.severity, f.confidence) == (
        "name",
        "CWE-22",
        Severity.HIGH,
        Confidence.HIGH,
    )
    # One line is kept, not the file.
    assert "root:x:0:0:root:/root:/bin/bash" in f.evidence and "daemon" not in f.evidence
    # The first path matched: the second was not asked for.
    assert not any("win.ini" in u for u in _probed(client))


def test_windows_is_asked_when_unix_is_not_there() -> None:
    ini = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
    f = _only(
        _run(
            TestClass.INJECTION_PROBES,
            _reading("file", "win.ini", ini),
            f"{BASE}/download?file=report.pdf",
        )[0]
    )
    assert f.cwe == "CWE-22" and "win.ini" in f.title + f.evidence


def test_a_parameter_that_names_no_file_is_not_asked_for_one() -> None:
    # "q" neither is called like a file nor holds one.
    found, client = _run(TestClass.INJECTION_PROBES, _reading("q"), f"{BASE}/search?q=shoes")
    assert found == []
    assert not any("passwd" in u or "win.ini" in u for u in _probed(client))


def test_a_page_that_shows_such_a_line_anyway_is_not_a_traversal() -> None:
    def documentation(m, u, h):
        return _html(f"<html><pre>{_PASSWD}</pre></html>")

    assert _run(TestClass.INJECTION_PROBES, documentation, f"{BASE}/docs?page=users.md")[0] == []


# ── Which parameters are asked ───────────────────────────────────────────────


def test_only_parameters_the_page_is_known_to_take_are_probed() -> None:
    # A page with no parameter of its own: nothing is guessed from a list.
    found, client = _run(
        TestClass.INJECTION_PROBES, lambda m, u, h: _html("<html>plain</html>"), f"{BASE}/"
    )
    assert found == [] and _probed(client) == []

    # Its own address's, its form's, and what the run was told (a crawl's).
    def with_form(m, u, h):
        return _html('<html><form method="get" action="/search"><input name="term"></form></html>')

    _, client = _run(
        TestClass.INJECTION_PROBES, with_form, f"{BASE}/search?sort=asc", found_params=("api_key",)
    )
    asked = {name for u in _probed(client) for name in parse_qs(urlsplit(u).query)}
    assert asked == {"sort", "term", "api_key"}
    # The page's own value stays while another parameter is probed.
    assert all(_q(u, "sort") for u in _probed(client))


def test_a_link_that_changes_something_is_left_alone() -> None:
    ctx = CheckContext()
    client = _client(_evaluating)
    assert run_check(TestClass.INJECTION_PROBES, client, f"{BASE}/cart/add?name=x", ctx) == []
    assert client.records == [] and any("changes something" in g for g in ctx.gaps)


def test_the_estimate_covers_what_is_sent() -> None:
    names = tuple(f"p{i}" for i in range(20))

    def page(m, u, h):
        return 200, {"Content-Type": "text/plain"}, "x"

    for tc in (TestClass.INJECTION_PROBES, TestClass.OUT_OF_BAND):
        client = _client(page)
        ctx = CheckContext(
            found_params=("file", "url", *names),
            oob=_session(lambda: {})[0] if tc == TestClass.OUT_OF_BAND else None,
        )
        run_check(tc, client, f"{BASE}/x?file=a.txt&url=http://a.example/", ctx)
        assert 0 < client.request_count <= estimate_requests([tc], wordlists.DEFAULTS, urls=1)


# ── Out of band ──────────────────────────────────────────────────────────────


def _session(hits, *, listening: bool = True, grace: float = 0.0):
    """A session whose listener is ``hits()``: token -> hits, as of now."""
    slept: list[float] = []
    session = OobSession(
        "http://callback.test:8787",
        lambda wanted: {t: h for t, h in hits().items() if t in wanted},
        lambda: listening,
        grace=grace,
        sleep=slept.append,
    )
    return session, slept


def _hit(url: str, remote: str = "93.184.216.34") -> tuple[str, store.Hit]:
    token = url.rsplit("/", 1)[1]
    return token, store.Hit(
        token, datetime.now(UTC) + timedelta(seconds=1), remote, "GET", f"/c/{token}", "curl/8"
    )


def _fetching(heard: dict, *, param: str = "url", header: str = "", remote: str = "93.184.216.34"):
    """A server that fetches the address in ``param`` (or in a request header)."""

    def handler(m, u, h):
        for value in (_q(u, param), h.get(header, "") if header else ""):
            if value.startswith("http://callback.test:8787/c/"):
                token, hit = _hit(value, remote)
                heard.setdefault(token, []).append(hit)
        return 200, {"Content-Type": "application/json"}, "{}"

    return handler


def test_a_server_that_fetches_what_it_is_handed_is_reported() -> None:
    heard: dict = {}
    session, _ = _session(lambda: heard)
    found, client = _run(
        TestClass.OUT_OF_BAND,
        _fetching(heard),
        f"{BASE}/api/preview?url=https://cdn.example/a.png&size=2",
        oob=session,
    )
    f = _only(found)
    assert (f.param, f.cwe, f.severity) == ("url", "CWE-918", Severity.HIGH)
    assert f.endpoint == "/api/preview" and f.test_class == "out_of_band"
    # From the target's own address: as sure as this gets.
    assert f.confidence == Confidence.HIGH and "the target's own address" in f.description
    assert "the callback listener received GET /c/" in f.evidence and "curl/8" in f.evidence
    # "size" names no address: it was not handed one.
    assert not any("callback.test" in _q(r.url, "size") for r in client.records)


def test_a_callback_from_somewhere_else_is_said_to_be() -> None:
    heard: dict = {}
    session, _ = _session(lambda: heard)
    f = _only(
        _run(
            TestClass.OUT_OF_BAND,
            _fetching(heard, remote="198.51.100.9"),
            f"{BASE}/api/preview?url=x",
            oob=session,
        )[0]
    )
    assert f.confidence == Confidence.MEDIUM
    assert "not the target's" in f.description and "198.51.100.9" in f.evidence


def test_an_address_in_a_request_header_is_handed_over_once_per_run() -> None:
    heard: dict = {}
    session, _ = _session(lambda: heard)
    ctx = CheckContext(oob=session)
    client = _client(_fetching(heard, header="Referer"))
    found = run_check(TestClass.OUT_OF_BAND, client, f"{BASE}/", ctx)
    found += run_check(TestClass.OUT_OF_BAND, client, f"{BASE}/about", ctx)
    f = _only(found)
    assert f.param == "header:Referer" and "the Referer request header" in f.title
    # One request carried the headers; each page was then read for its
    # parameter names, and has none.
    assert [r.url for r in client.records] == [f"{BASE}/", f"{BASE}/", f"{BASE}/about"]


def test_a_server_that_fetches_nothing_gets_no_finding_and_the_wait_is_bounded() -> None:
    session, slept = _session(lambda: {}, grace=3.0)
    ctx = CheckContext(oob=session)
    client = _client(lambda m, u, h: (200, {}, "ok"))
    assert run_check(TestClass.OUT_OF_BAND, client, f"{BASE}/api/preview?url=x", ctx) == []
    # After the last probe of the run: its grace, once, and still nothing.
    assert list(probes.settle(ctx)) == []
    assert 0 < sum(slept) <= 3.0 + 0.5


def test_a_late_callback_is_heard_when_the_run_settles() -> None:
    heard: dict = {}
    session, _ = _session(lambda: heard)
    ctx = CheckContext(oob=session)
    client = _client(lambda m, u, h: (200, {}, "ok"))
    assert run_check(TestClass.OUT_OF_BAND, client, f"{BASE}/api/preview?url=x", ctx) == []
    planted = next(p for p in session.planted.values() if p.param == "url")
    token, hit = _hit(planted.url)
    heard[token] = [hit]
    late = list(probes.settle(ctx))
    assert [f.param for f in late] == ["url"] and late[0].test_class == "out_of_band"
    # …and is not reported a second time.
    assert list(probes.settle(ctx)) == []


def test_nothing_is_handed_over_when_nobody_would_hear_it() -> None:
    for session, said in (
        (None, "no callback address is configured"),
        (_session(lambda: {}, listening=False)[0], "the callback listener is not running"),
    ):
        ctx = CheckContext(oob=session)
        client = _client(lambda m, u, h: (200, {}, "ok"))
        assert run_check(TestClass.OUT_OF_BAND, client, f"{BASE}/api/preview?url=x", ctx) == []
        assert client.records == []
        assert any(said in g for g in ctx.gaps), ctx.gaps


# ── The plan ─────────────────────────────────────────────────────────────────


def test_the_out_of_band_check_is_planned_only_with_a_callback_address(make_target) -> None:
    t = make_target(ready=True)
    plain = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t)
    assert TestClass.INJECTION_PROBES in plain.test_classes
    assert TestClass.OUT_OF_BAND not in plain.test_classes
    assert not any("Out of band" in n for n in plain.notes)
    assert any(n.startswith("Injection probes:") and "/etc/passwd" in n for n in plain.notes)

    with_callback = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, oob_available=True)
    assert TestClass.OUT_OF_BAND in with_callback.test_classes
    assert any(n.startswith("Out of band:") for n in with_callback.notes)
    assert with_callback.estimated_requests > plain.estimated_requests

    # Asked for by name where it cannot run: left out, and said.
    asked = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        t,
        only_checks=[TestClass.OUT_OF_BAND, TestClass.SECURITY_HEADERS],
    )
    assert asked.test_classes == [TestClass.SECURITY_HEADERS]
    assert any("Out of band not included" in n for n in asked.notes)
    assert (
        TestClass.INJECTION_PROBES
        not in build_plan(
            ScanProfile.FULL, ScanIntensity.PASSIVE, t, oob_available=True
        ).test_classes
    )


# ── Tokens ───────────────────────────────────────────────────────────────────


def test_a_token_is_recognised_and_nothing_else_is(monkeypatch) -> None:
    token = tokens.mint()
    assert tokens.is_ours(token) and tokens.token_in(f"/c/{token}") == token
    # Whatever the fetching application adds around it.
    assert tokens.token_in(f"/c/{token}/image.png?size=2") == token
    forged = token[:-1] + ("0" if token[-1] != "0" else "1")
    assert not tokens.is_ours(forged) and tokens.token_in(f"/c/{forged}") is None
    assert tokens.token_in("/c/" + "a" * 32) is None and tokens.token_in("/") is None
    assert tokens.token_in(f"/c/{token}ab") is None  # not a longer run of hex
    # Another installation's key signs other tokens.
    monkeypatch.setattr(get_settings(), "secret_key", "another-installations-secret-key-0123456789")
    assert not tokens.is_ours(token)


def test_the_public_address_must_be_one(monkeypatch) -> None:
    for value, expected in (
        ("", ""),
        ("http://10.0.0.5:8787/", "http://10.0.0.5:8787"),
        ("https://cb.example.test", "https://cb.example.test"),
        ("ftp://cb.example.test", ""),
        ("not an address", ""),
    ):
        monkeypatch.setattr(get_settings(), "oast_public_url", value)
        assert tokens.public_url() == expected


# ── The listener ─────────────────────────────────────────────────────────────


def _ask(port: int, raw: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(raw)
        s.settimeout(5)
        out = b""
        while chunk := s.recv(4096):
            out += chunk
        return out


@pytest.fixture
def running_listener():
    """A listener on a free port, writing what it records to a list."""
    recorded: list[tuple] = []

    def record(token, remote, method, path, agent) -> bool:
        recorded.append((token, remote, method, path, agent))
        return True

    listener = oast_listener.Listener(record)
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    asyncio.run_coroutine_threadsafe(listener.start("127.0.0.1", 0), loop).result(5)
    try:
        yield listener, recorded
    finally:
        asyncio.run_coroutine_threadsafe(listener.stop(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)


def test_the_listener_writes_down_a_request_for_a_token_of_ours(running_listener) -> None:
    listener, recorded = running_listener
    token = tokens.mint()
    answer = _ask(
        listener.port,
        f"GET /c/{token}/x.png HTTP/1.1\r\nHost: cb\r\nUser-Agent: fetcher/1.0\r\n\r\n".encode(),
    )
    assert answer.startswith(b"HTTP/1.1 200 OK") and answer.endswith(b"\r\n\r\nok")
    assert recorded == [(token, "127.0.0.1", "GET", f"/c/{token}/x.png", "fetcher/1.0")]


def test_the_listener_answers_everything_alike_and_keeps_nothing_else(running_listener) -> None:
    listener, recorded = running_listener
    same = _ask(listener.port, b"GET / HTTP/1.1\r\nHost: cb\r\n\r\n")
    for raw in (
        b"GET /c/" + b"a" * 32 + b" HTTP/1.1\r\n\r\n",  # a token nobody signed
        b"POST /c/../../etc/passwd HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello",
        b"\x00\x01\x02 not http\r\n\r\n",
    ):
        assert _ask(listener.port, raw) == same
    assert recorded == [] and listener.hits == 0


def test_the_listener_stops_writing_past_its_rate(monkeypatch) -> None:
    monkeypatch.setattr(oast_listener, "MAX_HITS_PER_MINUTE", 2)
    clock = [0.0]
    listener = oast_listener.Listener(lambda *a: True, now=lambda: clock[0])
    assert [listener._may_write() for _ in range(3)] == [True, True, False]
    clock[0] = 61.0
    assert listener._may_write()


# ── What was heard, in the database ──────────────────────────────────────────


def test_hits_are_kept_a_few_per_token_and_cut_to_size(db) -> None:
    token = tokens.mint()
    for i in range(store.MAX_HITS_PER_TOKEN + 2):
        wrote = store.record(db, token, "10.0.0.9", "GET", f"/c/{token}?n={i}", "ua\x00" * 200)
        assert wrote == (i < store.MAX_HITS_PER_TOKEN)
    other = tokens.mint()
    hits = store.hits_for(db, [token, other])
    assert list(hits) == [token] and len(hits[token]) == store.MAX_HITS_PER_TOKEN
    first = hits[token][0]
    assert (first.remote_addr, first.method) == ("10.0.0.9", "GET")
    assert len(first.user_agent) <= 200 and "\x00" not in first.user_agent


def test_a_listener_that_stopped_reporting_is_not_listening(db) -> None:
    from sqlalchemy import text

    assert store.listening(db) is False  # nobody ever reported
    store.beat(db, 8787)
    assert store.listening(db) is True
    db.execute(text("UPDATE oob_listener SET last_seen_at = now() - interval '10 minutes'"))
    db.commit()
    assert store.listening(db) is False


def test_the_engines_endpoint_says_what_is_available(
    client, make_user, login, db, monkeypatch
) -> None:
    from app.rbac import Role

    login(make_user(Role.LEAD))
    out = client.get("/api/system/scan-engines").json()
    assert out["out_of_band"] == {"available": False, "listening": False}
    assert isinstance(out["render"]["available"], bool)
    monkeypatch.setattr(get_settings(), "oast_public_url", "http://10.0.0.5:8787")
    assert client.get("/api/system/scan-engines").json()["out_of_band"] == {
        "available": True,
        "listening": False,
    }
    store.beat(db, 8787)
    assert client.get("/api/system/scan-engines").json()["out_of_band"]["listening"] is True


# ── A specification's parameter names ────────────────────────────────────────


def test_a_scoped_function_is_probed_for_the_parameters_its_specification_names(
    make_target,
) -> None:
    from app.scanning import focus

    endpoint = {
        "function_id": None,
        "path": "/api/report",
        "method": "GET",
        "params": [
            {"name": "template", "in": "query"},
            {"name": "id", "in": "path"},
            {"name": "X-Trace", "in": "header"},
            {"name": "bad name", "in": "query"},
            {"name": "format"},  # no place given: a query parameter
            {"name": "template", "in": "query"},
        ],
    }
    # The query parameters, as names a probe can carry — not a path's or a header's.
    assert focus.query_names(endpoint) == ("template", "format")
    assert focus.query_names({"path": "/x"}) == () and focus.query_names("/x") == ()

    # A function's page shows nothing: without the names, nothing is asked.
    def reads_template(m, u, h):
        value = _q(u, "template")
        if value.endswith("etc/passwd"):
            return 200, {"Content-Type": "text/plain"}, _PASSWD
        return 200, {"Content-Type": "application/json"}, "{}"

    url = f"{BASE}/api/report"
    assert _run(TestClass.INJECTION_PROBES, reads_template, url)[0] == []
    found, _client = _run(
        TestClass.INJECTION_PROBES, reads_template, url, found_params=focus.query_names(endpoint)
    )
    assert [(f.cwe, f.param) for f in found] == [("CWE-22", "template")]

    # The plan allows for them in the reflection and redirect probes.
    t = make_target(ready=True)
    bare = dict(endpoint, params=[])
    with_names = build_plan(ScanProfile.FOCUS, ScanIntensity.ACTIVE, t, [endpoint])
    without = build_plan(ScanProfile.FOCUS, ScanIntensity.ACTIVE, t, [bare])
    assert with_names.estimated_requests == without.estimated_requests + 2 * 2
