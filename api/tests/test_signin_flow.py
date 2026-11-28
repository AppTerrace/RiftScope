"""The sign-in as the scan's browser saw it (app/scanning/signin_flow.py):
what its trace keeps, what an authorization request read off it shows, and
the one endpoint of the target's own asked again with another return
address — against an authorization endpoint that holds ``redirect_uri`` to
the client's, one that compares its start, and one that takes anything."""

import http.server
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from cvss import CVSS3

from app.config import get_settings
from app.enums import Confidence, Severity, TargetAuthKind
from app.scanning import render, session_checks, signin_flow
from app.scanning.access_matrix import Account
from app.scanning.auth import AuthError, AuthSession, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from tests import sso_app

SECRET_STATE = "st-4f1c9a7e2b"


def _band(score: float) -> str:
    for name, top in (("info", 0.0), ("low", 3.9), ("medium", 6.9), ("high", 8.9)):
        if score <= top:
            return name
    return "critical"


def _consistent(findings) -> None:
    for f in findings:
        assert _band(float(CVSS3(f.cvss_vector).scores()[0])) == f.severity.value, f.title


# ── the trace ────────────────────────────────────────────────────────────────


def test_a_trace_keeps_where_and_which_names_and_no_value() -> None:
    entry = signin_flow.traced(
        "get",
        "https://id.example/oauth/authorize?response_type=code&client_id=portal-7"
        f"&state={SECRET_STATE}&redirect_uri=https%3A%2F%2Fshop.example%2Fcb&scope=openid#frag",
        "document",
        True,
    )
    assert entry == {
        "method": "GET",
        "at": "https://id.example/oauth/authorize",
        "names": ["client_id", "redirect_uri", "response_type", "scope", "state"],
        "kind": "document",
        "nav": True,
        "response_type": "code",
    }
    said = repr(entry)
    for value in (SECRET_STATE, "portal-7", "shop.example", "openid"):
        assert value not in said
    # What response_type asks for is kept only in the protocol's own words.
    odd = signin_flow.traced("GET", "https://id.example/a?response_type=s3cret&client_id=x")
    assert odd is not None and odd["response_type"] == ""
    both = signin_flow.traced("GET", "https://id.example/a?response_type=token%20id_token")
    assert both is not None and both["response_type"] == "id_token token"
    assert signin_flow.traced("GET", "javascript:alert(1)") is None
    # What is handed over is held to that shape again.
    handed = [
        {**entry, "at": entry["at"] + f"?state={SECRET_STATE}", "names": ["state", "a b", 7]},
        {"at": 5},
        "not an entry",
    ]
    [kept] = signin_flow.clean(handed)
    assert kept["at"] == "https://id.example/oauth/authorize" and kept["names"] == ["7", "state"]
    assert signin_flow.clean(None) == []


# ── read, nothing sent ───────────────────────────────────────────────────────


def _account(base_url: str, *requests: tuple[str, str, str]) -> Account:
    """An account whose browser sign-in asked ``requests``: (method, url, kind)."""
    spec = build_auth_spec(
        kind=TargetAuthKind.BROWSER,
        config={"login_url": f"{base_url}/sso/start", "username": "ada"},
        secret={"password": "x"},
    )
    session = AuthSession(spec, base_url)
    trace = [signin_flow.traced(m, u, kind, kind == "document") for m, u, kind in requests]
    session.sign_in_trace = [t for t in trace if t is not None]
    return Account("primary", 100, session, own=True, name="ada")


SHOP = "https://shop.example"
IDP = "https://id.example/authorize"


def _read(*requests: tuple[str, str, str]):
    return list(signin_flow.read(_account(SHOP, *requests), SHOP))


def test_an_authorization_request_with_nothing_to_tie_its_answer_is_a_lead() -> None:
    found = _read(("GET", f"{IDP}?response_type=code&client_id=portal&scope=openid", "document"))
    [f] = found
    assert f.title == "Sign-in's authorization request carries neither state nor a code challenge"
    # Read off what the browser asked, nothing sent: a lead.
    assert (f.severity, f.confidence, f.cwe) == (Severity.LOW, Confidence.MEDIUM, "CWE-352")
    assert (f.endpoint, f.param) == (IDP, "state")
    assert "client_id, response_type, scope" in f.evidence and "portal" not in f.evidence
    _consistent(found)


def test_a_sound_authorization_request_is_no_lead() -> None:
    sound = f"{IDP}?response_type=code&client_id=portal&state=x&code_challenge=y"
    assert _read(("GET", sound, "document")) == []
    # A code challenge ties the answer to the browser as a state does.
    assert (
        _read(("GET", f"{IDP}?response_type=code&client_id=p&code_challenge=y", "document")) == []
    )
    assert _read(("GET", f"{IDP}?response_type=code&client_id=p&state=x", "document")) == []
    # A request that is no authorization request is not read as one.
    assert _read(("GET", f"{SHOP}/search?q=1", "document")) == []
    assert _read(("POST", f"{IDP}?response_type=code&client_id=p", "document")) == []


def test_the_implicit_flow_is_a_lead() -> None:
    found = _read(("GET", f"{IDP}?response_type=token&client_id=portal&state=x", "document"))
    [f] = found
    assert f.title == ("Sign-in uses the implicit flow: the access token comes back in the address")
    assert (f.severity, f.confidence, f.param) == (Severity.LOW, Confidence.MEDIUM, "response_type")
    _consistent(found)


def test_a_code_redeemed_by_the_page_without_a_challenge_is_a_lead() -> None:
    authorize = f"{IDP}?response_type=code&client_id=spa&state=x&redirect_uri=u"
    found = _read(
        ("GET", authorize, "document"),
        ("GET", f"{SHOP}/cb?code=abc&state=x", "document"),
        ("POST", "https://id.example/oauth/token", "fetch"),
    )
    [f] = found
    assert f.title == "Sign-in redeems its code in the browser without a code challenge (PKCE)"
    assert (f.severity, f.confidence, f.cwe) == (Severity.MEDIUM, Confidence.MEDIUM, "CWE-294")
    assert "POST https://id.example/oauth/token" in f.evidence
    _consistent(found)
    # With a challenge there is nothing to report; nor where the server
    # redeems the code (no request of the page's script to a token endpoint).
    assert _read(("GET", authorize + "&code_challenge=c", "document"), found_token()) == []
    assert _read(("GET", authorize, "document"), ("GET", f"{SHOP}/cb", "document")) == []


def found_token() -> tuple[str, str, str]:
    return ("POST", "https://id.example/oauth/token", "fetch")


# ── asked again, with both keys ──────────────────────────────────────────────


@dataclass
class Provider:
    """An authorization endpoint of the target's own. ``holds``: how it
    compares ``redirect_uri`` with what its client registered — "exact",
    "prefix" (the start of it) or "nothing"."""

    holds: str = "exact"
    port: int = 0
    requests: list[tuple[str, dict[str, list[str]], str]] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def registered(self) -> str:
        return f"{self.url}/sso/callback"


def _provider(provider: Provider) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            query = parse_qs(parts.query)
            provider.requests.append((parts.path, query, self.headers.get("Cookie", "")))
            back = query.get("redirect_uri", [""])[0]
            taken = {
                "exact": back == provider.registered,
                "prefix": back.startswith(f"{provider.url}/sso/"),
                "nothing": True,
            }[provider.holds]
            if parts.path != "/oauth/authorize" or not taken:
                body = b"<h1>Invalid redirect_uri</h1>"
                self.send_response(400 if parts.path == "/oauth/authorize" else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            # Nobody is signed in. Asked not to prompt, the endpoint answers
            # its client with an error; else it shows its own login.
            state = quote(query.get("state", [""])[0], safe="")
            where = (
                f"{back}?error=login_required&state={state}"
                if query.get("prompt") == ["none"]
                else "/login"
            )
            self.send_response(302)
            self.send_header("Location", where)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Handler


@contextmanager
def providing(provider: Provider) -> Iterator[Provider]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _provider(provider))
    provider.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield provider
    finally:
        server.shutdown()
        server.server_close()


def _asked_again(provider: Provider, *, both_keys: bool = True, listener: str = ""):
    now = datetime.now(UTC)
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=both_keys,
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=8.0,
    )
    authorize = (
        f"{provider.url}/oauth/authorize?response_type=code&client_id=portal"
        f"&redirect_uri={quote(provider.registered, safe='')}&state={SECRET_STATE}&scope=openid"
    )
    account = _account(provider.url, ("GET", authorize, "document"))
    assert account.session is not None
    account.session.authorization_requests = [authorize]
    said: list[str] = []
    found = list(signin_flow.ask_again(client, provider.url, account, listener=listener, said=said))
    return found, said, client


def test_an_endpoint_that_redirects_to_any_address_is_found() -> None:
    with providing(Provider(holds="nothing")) as provider:
        found, _said, client = _asked_again(provider, listener="https://cb.riftscope.test:8787")
        [f] = found
        assert f.title == "Authorization endpoint redirects to an address that is not the client's"
        assert (f.cwe, f.severity, f.confidence) == ("CWE-601", Severity.HIGH, Confidence.HIGH)
        assert (f.endpoint, f.param) == ("/oauth/authorize", "redirect_uri")
        # Judged by where the redirect leads: the listener's host.
        assert "Location: https://cb.riftscope.test/riftscope-" in f.evidence
        assert "(parameters: error, state)" in f.evidence and f.proof
        _consistent(found)
        # One request: no session, no prompt, and a state of its own — the
        # sign-in's own state is not sent again, nor written down.
        [(path, query, cookie)] = provider.requests
        assert path == "/oauth/authorize" and cookie == ""
        assert query["prompt"] == ["none"] and query["client_id"] == ["portal"]
        assert query["state"] != [SECRET_STATE]
        assert SECRET_STATE not in f.evidence + f.description
        assert client.request_count <= signin_flow.REQUEST_BOUND


def test_an_endpoint_that_compares_the_start_of_the_address_is_a_lead() -> None:
    with providing(Provider(holds="prefix")) as provider:
        found, _said, _client = _asked_again(provider)
        [f] = found
        assert f.title == "Authorization endpoint redirects to a path beside the client's own"
        assert (f.severity, f.confidence) == (Severity.MEDIUM, Confidence.MEDIUM)
        assert f.param == "redirect_uri (path)" and "/sso/riftscope-" in f.evidence
        _consistent(found)
        # Without a listener the other host is a name that cannot exist.
        first, second = provider.requests
        assert urlsplit(first[1]["redirect_uri"][0]).hostname == signin_flow.ELSEWHERE
        assert second[1]["redirect_uri"][0].startswith(f"{provider.url}/sso/riftscope-")


def test_an_endpoint_that_holds_the_address_to_its_clients_reports_nothing() -> None:
    with providing(Provider(holds="exact")) as provider:
        found, said, _client = _asked_again(provider)
        assert found == [] and said == []
        assert len(provider.requests) == signin_flow.REQUESTS_PER_ENDPOINT


def test_without_both_keys_nothing_is_asked_again() -> None:
    with providing(Provider(holds="nothing")) as provider:
        found, _said, _client = _asked_again(provider, both_keys=False)
        assert found == [] and provider.requests == []


def test_an_endpoint_at_a_sign_in_host_is_read_and_never_asked_again() -> None:
    """Only the target's own host is asked again: an identity provider is
    somebody else's, named for the login and for nothing more."""
    with providing(Provider(holds="nothing")) as provider:
        now = datetime.now(UTC)
        client = ScopedHttpClient(
            EgressContext(
                allowed_hosts=frozenset({"127.0.0.1"}),
                window_start=now - timedelta(hours=1),
                window_end=now + timedelta(hours=1),
                allow_private_ips=True,
                allow_destructive=True,
            ),
            rate_limiter=RateLimiter(1000.0),
            timeout=8.0,
        )
        elsewhere = (
            f"http://localhost:{provider.port}/oauth/authorize?response_type=code&client_id=p"
        )
        account = _account(provider.url, ("GET", elsewhere, "document"))
        assert account.session is not None
        account.session.authorization_requests = [elsewhere + "&redirect_uri=http%3A%2F%2Fx%2Fcb"]
        assert list(signin_flow.ask_again(client, provider.url, account)) == []
        assert provider.requests == []
        # …and it is still read.
        assert len(list(signin_flow.read(account, provider.url))) == 1


# ── in a real browser ────────────────────────────────────────────────────────


@pytest.fixture
def chromium(monkeypatch) -> None:
    if not render.available():
        pytest.skip("Node is not installed: the browser login is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)


def _signed_in(sso: sso_app.Sso) -> ScopedHttpClient:
    spec = build_auth_spec(
        kind=TargetAuthKind.BROWSER,
        config={
            "login_url": f"{sso.url}/sso/start",
            "username": sso_app.USER,
            "logged_in_url": f"{sso.url}/portal",
            "logged_in_contains": "Portal of",
            "sign_in_hosts": [f"localhost:{sso.idp_port}"],
        },
        secret={"password": sso_app.PASSWORD},
    )
    now = datetime.now(UTC)
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=False,
            allowed_ports=frozenset({sso.port}),
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=8.0,
        user_agent="RiftScope-test/1.0",
        auth=AuthSession(spec, sso.url),
    )
    try:
        client.prepare()
    except AuthError as e:
        if "did not start" in str(e):
            pytest.skip(f"no browser here: {e}")
        raise
    return client


def _session_findings(sso: sso_app.Sso, client: ScopedHttpClient):
    accounts = [Account("primary", 100, client.auth, own=True, name=sso_app.USER)]
    limits: list[str] = []
    return list(session_checks.check(client, sso.url + "/", accounts, gaps=[], limits=limits))


def test_the_scans_browser_hands_back_what_its_sign_in_asked(chromium) -> None:
    asks = {"response_type": "code", "client_id": "portal", "scope": "openid profile"}
    with sso_app.serving(sso_app.Sso(authorize_with=asks)) as sso:
        client = _signed_in(sso)
        session = client.auth
        assert session is not None and session.verified
        at = [t["at"] for t in session.sign_in_trace]
        # The target's own pages and the sign-in host its login names.
        assert f"{sso.url}/sso/start" in at and f"{sso.idp}/authorize" in at
        [asked] = [t for t in session.sign_in_trace if signin_flow.is_authorization(t)]
        assert asked["names"] == ["client_id", "response_type", "return", "scope"]
        assert asked["response_type"] == "code"
        # Names, never values: not the client, not the code the provider gave.
        written = repr(session.sign_in_trace)
        assert "portal" not in written.replace("/portal", "") and "openid" not in written
        assert all("?" not in t["at"] for t in session.sign_in_trace)
        for code in sso.grants:
            assert code not in written
        # The provider is not the target's own host: nothing is kept to ask again.
        assert session.authorization_requests == []
        # The session check reads it: no state, no code challenge.
        found = _session_findings(sso, client)
        [lead] = [f for f in found if f.param == "state"]
        assert lead.endpoint == f"{sso.idp}/authorize" and lead.confidence == Confidence.MEDIUM


def test_a_sign_in_whose_request_carries_a_state_is_no_lead(chromium) -> None:
    asks = {"response_type": "code", "client_id": "portal", "state": "s1", "code_challenge": "c"}
    with sso_app.serving(sso_app.Sso(authorize_with=asks)) as sso:
        client = _signed_in(sso)
        found = _session_findings(sso, client)
        assert not [f for f in found if f.cwe in ("CWE-352", "CWE-522", "CWE-294")]
