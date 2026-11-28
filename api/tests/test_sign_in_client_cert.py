"""A client certificate (mutual TLS): presented by the scan's client on every
connection to the target's own origin, and nowhere else.

The stand-in speaks TLS on a loopback socket and asks for a certificate its
own authority issued; every test here makes real handshakes with it.
"""

from __future__ import annotations

import os
from datetime import timedelta

import pytest

from app.enums import TargetAuthKind
from app.scanning import client_cert, transport
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.transport import RequestFailed, TargetNotAnswering

from .sign_in_standins import HOST, Asked, Authority, Standin, client


@pytest.fixture(autouse=True)
def _no_outbound_proxy(monkeypatch) -> None:
    monkeypatch.setattr(transport, "_outbound_proxy_applies", lambda url: False)


@pytest.fixture(scope="module")
def authority() -> Authority:
    return Authority()


@pytest.fixture(scope="module")
def mira(authority):
    return authority.issue("mira")


@pytest.fixture(scope="module")
def omar(authority):
    return authority.issue("omar")


_LOGIN_PAGE = (
    '<form method="post"><input name="username"><input type="password" name="password"></form>'
)


def _who(asked: Asked):
    return 200, {}, f"{asked.presented or 'nobody'} on {asked.connection}"


@pytest.fixture
def gated(authority):
    """Takes no connection without a certificate of its authority."""
    standin = Standin(_who, authority, "required")
    try:
        yield standin
    finally:
        standin.stop()


@pytest.fixture
def asking(authority):
    """Asks for a certificate and serves those who present none as well."""
    standin = Standin(_who, authority, "optional")
    try:
        yield standin
    finally:
        standin.stop()


def _secret(pem, passphrase: str = "") -> dict:
    return {
        "client_certificate": pem.certificate,
        "client_key": pem.key,
        **({"client_key_passphrase": passphrase} if passphrase else {}),
    }


def _only_certificate(base: str, pem, **config) -> AuthSession:
    spec = build_auth_spec(kind=TargetAuthKind.CERTIFICATE, config=config, secret=_secret(pem))
    return AuthSession(spec, base)


def _header_and_certificate(base: str, pem, token: str = "tok-12345678") -> AuthSession:  # noqa: S107
    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER,
        config={},
        secret={"header_value": f"Bearer {token}", **_secret(pem)},
    )
    return AuthSession(spec, base)


# ── what is taken for a certificate ──────────────────────────────────────────


def test_a_certificate_says_what_it_is_and_nothing_secret(authority, mira) -> None:
    said = client_cert.describe(mira.certificate)
    assert said["subject"] == "CN=mira" and said["issuer"] == "CN=RiftScope test CA"
    assert len(said["sha256"]) == 64 and said["chain"] == 1
    held = client_cert.checked(mira.certificate, mira.key)
    assert held.fingerprint == said["sha256"]
    # With its issuer after it: still the same certificate, a chain of two.
    chained = client_cert.checked(mira.certificate + authority.pem, mira.key)
    assert chained.fingerprint == said["sha256"]
    assert client_cert.describe(chained.certificate)["chain"] == 2


def test_what_cannot_be_presented_is_refused_when_it_is_saved(authority, mira, omar) -> None:
    with pytest.raises(ValueError, match="is not PEM"):
        client_cert.checked("MIIB…", mira.key)
    with pytest.raises(ValueError, match="key is not PEM"):
        client_cert.checked(mira.certificate, "a key")
    with pytest.raises(ValueError, match="key is not this certificate's"):
        client_cert.checked(mira.certificate, omar.key)
    locked = authority.issue("locked", passphrase="open-sesame-42")
    with pytest.raises(ValueError, match="give its passphrase"):
        client_cert.checked(locked.certificate, locked.key)
    with pytest.raises(ValueError, match="does not open with this passphrase"):
        client_cert.checked(locked.certificate, locked.key, "wrong")
    assert client_cert.checked(locked.certificate, locked.key, "open-sesame-42")
    ended = authority.issue("ended", ends=timedelta(days=-1))
    with pytest.raises(ValueError, match="ended on"):
        client_cert.checked(ended.certificate, ended.key)
    with pytest.raises(ValueError, match="a certificate and its private key, both"):
        build_auth_spec(
            kind=TargetAuthKind.HEADER,
            config={},
            secret={"header_value": "Bearer x", "client_certificate": mira.certificate},
        )
    with pytest.raises(ValueError, match="certificate and its key are required"):
        build_auth_spec(kind=TargetAuthKind.CERTIFICATE, config={}, secret={})


def test_where_no_file_can_be_kept_in_memory_the_key_is_on_disk_for_a_moment_only(
    mira, monkeypatch, tmp_path
) -> None:
    """The TLS library reads a key from a file. Where this host has no file
    that exists in memory alone, it is one of this user's own, in a directory
    of its own, and gone when the library has read it."""
    import ssl
    import tempfile

    monkeypatch.setattr(client_cert, "_in_memory", lambda texts: None)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    seen: list[tuple[int, int]] = []
    load = ssl.SSLContext.load_cert_chain

    def watching(self, certfile, keyfile=None, password=None):
        seen.append(
            (os.stat(keyfile).st_mode & 0o777, os.stat(os.path.dirname(keyfile)).st_mode & 0o777)
        )
        return load(self, certfile, keyfile, password)

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", watching)
    assert client_cert.checked(mira.certificate, mira.key).fingerprint
    assert seen == [(0o600, 0o700)]
    assert list(tmp_path.iterdir()) == []


def test_the_key_and_its_passphrase_are_masked(authority) -> None:
    locked = authority.issue("locked", passphrase="open-sesame-42")
    spec = build_auth_spec(
        kind=TargetAuthKind.CERTIFICATE, config={}, secret=_secret(locked, "open-sesame-42")
    )
    session = AuthSession(spec, f"https://{HOST}")
    scan = client(session)
    body = "".join(line for line in locked.key.splitlines() if not line.startswith("-----"))
    assert "open-sesame-42" in session.secret_values()
    assert scan.masked(f"passphrase open-sesame-42, key {body}") == (
        "passphrase [REDACTED:credential], key [REDACTED:credential]"
    )
    assert scan.masked(locked.key.strip()) == "[REDACTED:credential]"
    # The certificate itself is not a secret: every server it is shown to sees it.
    assert locked.certificate.strip() not in session.secret_values()


# ── on the wire ──────────────────────────────────────────────────────────────


def test_the_certificate_is_presented_and_without_one_nothing_is_reached(gated, mira) -> None:
    scan = client(_only_certificate(gated.base, mira))
    scan.prepare()
    assert scan.get(gated.url("/")).text == "mira on 1"
    # Twin: the same target, a client that was given no certificate.
    bare = client()
    with pytest.raises(RequestFailed):
        bare.get(gated.url("/"))
    assert [a.presented for a in gated.asked] == ["mira"]


def test_a_key_with_a_passphrase_is_presented_too(gated, authority) -> None:
    locked = authority.issue("locked", passphrase="open-sesame-42")
    spec = build_auth_spec(
        kind=TargetAuthKind.CERTIFICATE, config={}, secret=_secret(locked, "open-sesame-42")
    )
    scan = client(AuthSession(spec, gated.base))
    assert scan.get(gated.url("/")).text.startswith("locked on")


def test_the_pin_and_the_servers_own_certificate_hold_as_before(
    gated, authority, mira, tmp_path, monkeypatch
) -> None:
    """With verification on: the connection goes to the vetted address under
    the target's name, the server's certificate is checked against that name,
    and the client's is presented all the same."""
    trusted = tmp_path / "ca.pem"
    trusted.write_text(authority.pem)
    monkeypatch.setenv("SSL_CERT_FILE", os.fspath(trusted))
    dialled: list[str] = []
    scan = client(
        _only_certificate(gated.base, mira),
        verify_tls=True,
        resolver=lambda host: dialled.append(host) or ["127.0.0.1"],
    )
    assert scan.get(gated.url("/")).text == "mira on 1"
    assert dialled == [HOST] and gated.asked[-1].headers["host"] == f"{HOST}:{gated.port}"
    # Twin: the same server under a name its certificate is not for is refused,
    # certificate or no certificate.
    other = "other.example.test"
    session = _only_certificate(f"https://{other}:{gated.port}", mira)
    from .sign_in_standins import context

    wrong = client(session, verify_tls=True, ctx=context(other))
    with pytest.raises(RequestFailed, match="(?i)certificate"):
        wrong.get(f"https://{other}:{gated.port}/")
    assert len(gated.asked) == 1


def test_a_kept_connection_is_one_certificates_alone(asking, mira, omar) -> None:
    scan = client(_header_and_certificate(asking.base, mira), keep_connections=True)
    scan.prepare()
    other = _only_certificate(asking.base, omar)
    scan.sign_in(other, "omar")
    said = [
        scan.get(asking.url("/a")).text,
        scan.request("GET", asking.url("/a"), session=other).text,
        scan.get(asking.url("/b")).text,
        scan.request("GET", asking.url("/b"), session=other).text,
    ]
    # Each account's requests went down its own connection, kept open for it.
    assert said == ["mira on 1", "omar on 2", "mira on 1", "omar on 2"]
    assert scan.connections_reused == 2
    scan.close()


def test_a_certificate_that_is_the_account_is_left_off_a_request_as_nobody(asking, mira) -> None:
    scan = client(_only_certificate(asking.base, mira), keep_connections=True)
    scan.prepare()
    assert scan.get(asking.url("/a")).text == "mira on 1"
    # As nobody: no certificate, and not down the connection that presented one.
    assert scan.request("GET", asking.url("/a"), anonymous=True).text == "nobody on 2"
    assert scan.get(asking.url("/b")).text == "mira on 1"
    scan.close()


def test_a_certificate_beside_a_login_is_how_the_connection_is_made(gated, mira) -> None:
    """The certificate opens the door and the token says who came through
    it: a request as nobody leaves the token off and still gets in the door —
    and an account without a certificate of its own comes through the
    target's."""
    seen: list[tuple[str, str]] = []
    gated.handler = lambda asked: (
        seen.append((asked.presented, asked.headers.get("authorization", ""))) or (200, {}, "ok")
    )
    scan = client(_header_and_certificate(gated.base, mira))
    scan.prepare()
    scan.get(gated.url("/a"))
    scan.request("GET", gated.url("/a"), anonymous=True)
    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER, config={}, secret={"header_value": "Bearer other-87654321"}
    )
    other = AuthSession(spec, gated.base)
    scan.sign_in(other, "auditor")
    scan.request("GET", gated.url("/a"), session=other)
    assert seen == [
        ("mira", "Bearer tok-12345678"),
        ("mira", ""),
        ("mira", "Bearer other-87654321"),
    ]


def test_requests_that_leave_the_certificate_off_do_not_make_the_target_look_dead(
    gated, mira
) -> None:
    scan = client(_only_certificate(gated.base, mira))
    scan.prepare()
    for _ in range(transport.UNANSWERED_IN_A_ROW + 2):
        with pytest.raises(RequestFailed):
            scan.request("GET", gated.url("/a"), anonymous=True)
    # The target answers the scan itself as before.
    assert scan.get(gated.url("/a")).text.startswith("mira on")
    # Twin: a client with no certificate at all, turned away each time, does
    # conclude that the target is not answering.
    bare = client()
    with pytest.raises(TargetNotAnswering):
        for _ in range(transport.UNANSWERED_IN_A_ROW + 2):
            with pytest.raises(RequestFailed):
                bare.get(gated.url("/a"))


def test_the_certificate_goes_to_the_targets_own_origin_only(asking, authority, mira) -> None:
    elsewhere = Standin(_who, authority, "optional")
    try:
        scan = client(_only_certificate(asking.base, mira))
        scan.prepare()
        assert scan.get(asking.url("/")).text.startswith("mira")
        # The same name on another port: asked for a certificate, shown none.
        assert scan.get(elsewhere.url("/")).text.startswith("nobody")
    finally:
        elsewhere.stop()


def test_a_login_presents_the_certificate_as_every_request_does(gated, mira) -> None:
    def app(asked: Asked):
        if asked.path == "/login" and asked.method == "POST":
            ok = b"password=correct-horse-battery" in asked.body
            return (
                (302, {"Location": "/home", "Set-Cookie": "sid=s-1234567890; Path=/"}, "")
                if ok
                else (200, {}, '<form><input name="password" type="password"></form>')
            )
        if asked.path == "/login":
            return 200, {}, _LOGIN_PAGE
        return 200, {}, f"home of {asked.presented}"

    gated.handler = app
    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={
            "login_url": gated.url("/login"),
            "username": "mira",
            "logged_in_url": gated.url("/home"),
            "logged_in_contains": "home of mira",
        },
        secret={"password": "correct-horse-battery", **_secret(mira)},
    )
    session = AuthSession(spec, gated.base)
    scan = client(session)
    scan.prepare()
    assert session.verified
    assert {a.presented for a in gated.asked} == {"mira"}
    assert [a.method for a in gated.asked] == ["GET", "POST", "GET", "GET"]
