"""Email, sent through the standard library's own client to a real SMTP server
(tests/smtp_server.py): real sockets, a real TLS handshake, the real
conversation. What tests/test_notifications.py does with a class that only
looks like smtplib.SMTP, done with the thing itself — the implicit-TLS path
(port 465's) among it, which had no test at all."""

import ssl

import pytest

from app import notify
from app.config import get_settings
from tests.smtp_server import SmtpServer, make_certificate


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    return make_certificate(tmp_path_factory.mktemp("smtp"))


@pytest.fixture
def relay(monkeypatch, certificate):
    """Point RiftScope's mail settings at a server, trusting its certificate
    the way an operator does for a relay with a private one (SSL_CERT_FILE)."""

    def use(server: SmtpServer, *, trust: bool = True, **settings) -> None:
        s = get_settings()
        monkeypatch.setattr(s, "smtp_host", "localhost")
        monkeypatch.setattr(s, "smtp_port", server.port)
        monkeypatch.setattr(s, "smtp_from", "RiftScope <riftscope@example.test>")
        monkeypatch.setattr(s, "smtp_user", None)
        monkeypatch.setattr(s, "smtp_password", None)
        monkeypatch.setattr(s, "smtp_starttls", True)
        monkeypatch.setattr(s, "smtp_implicit_tls", None)
        monkeypatch.setattr(s, "notify_timeout_seconds", 10)
        for name, value in settings.items():
            monkeypatch.setattr(s, name, value)
        if trust:
            monkeypatch.setenv("SSL_CERT_FILE", str(certificate[0]))
        else:
            monkeypatch.delenv("SSL_CERT_FILE", raising=False)

    return use


def _send() -> None:
    notify.send_email(
        ["lead@example.test", "tester@example.test"],
        "Scan finished: shop.example",
        "3 findings, 1 new.\n.A line that starts with a dot.\nÜber die Zeile.\n",
    )


def test_a_message_goes_through_starttls_and_arrives_whole(relay, certificate) -> None:
    with SmtpServer(certificate=certificate) as server:
        relay(server)
        _send()
    (got,) = server.received
    assert got.encrypted is True
    assert got.sender == "riftscope@example.test"
    assert got.recipients == ["lead@example.test", "tester@example.test"]
    assert "Subject: Scan finished: shop.example" in got.data
    assert "From: RiftScope <riftscope@example.test>" in got.data


def test_implicit_tls_is_spoken_on_a_port_said_to_speak_it(relay, certificate) -> None:
    """Port 465's way: TLS from the first byte. The relay here is on a port
    of its own, which RS_SMTP_IMPLICIT_TLS is for."""
    with SmtpServer(certificate=certificate, implicit_tls=True) as server:
        relay(server, smtp_implicit_tls=True)
        _send()
    (got,) = server.received
    assert got.encrypted is True
    assert got.recipients == ["lead@example.test", "tester@example.test"]


def test_the_credentials_cross_only_an_encrypted_connection(relay, certificate) -> None:
    with SmtpServer(certificate=certificate, credentials=("riftscope", "s3cret-pass")) as server:
        relay(server, smtp_user="riftscope", smtp_password="s3cret-pass")
        _send()
    (got,) = server.received
    assert got.user == "riftscope"
    assert got.credentials_encrypted is True and got.encrypted is True


def test_a_wrong_password_is_an_error_and_nothing_is_sent(relay, certificate) -> None:
    with SmtpServer(certificate=certificate, credentials=("riftscope", "s3cret-pass")) as server:
        relay(server, smtp_user="riftscope", smtp_password="not-it")
        with pytest.raises(Exception, match="535|uthentication"):
            _send()
    assert server.received == []


def test_a_certificate_that_is_not_trusted_is_refused(relay, certificate) -> None:
    """The relay's certificate is checked: nothing is sent to a server that
    cannot show it is the one that was named."""
    with SmtpServer(certificate=certificate) as server:
        relay(server, trust=False)
        with pytest.raises(ssl.SSLError):
            _send()
    with SmtpServer(certificate=certificate, implicit_tls=True) as server:
        relay(server, trust=False, smtp_implicit_tls=True)
        with pytest.raises(ssl.SSLError):
            _send()
    assert server.received == []


def test_a_relay_without_tls_is_used_only_when_told_so(relay) -> None:
    with SmtpServer() as server:
        # Asked for STARTTLS (the default), and the relay does not offer it.
        relay(server)
        with pytest.raises(Exception, match="STARTTLS"):
            _send()
        assert server.received == []
        relay(server, smtp_starttls=False)
        _send()
    (got,) = server.received
    assert got.encrypted is False
