"""What the application refuses to start on (app/config.py, app/main.py)."""

import pytest

from app.config import Settings
from app.main import create_app

GOOD_KEY = "k9" * 32
REAL_VENDOR_KEY = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n"
    "-----END PUBLIC KEY-----\n"
)


def _settings(**kw) -> Settings:
    base = {
        "secret_key": GOOD_KEY,
        "vendor_public_key": REAL_VENDOR_KEY,
        "trust_dev_vendor_key": False,  # the test environment asks for it; these do not
        "_env_file": None,
    }
    return Settings(**{**base, **kw})


@pytest.mark.parametrize(
    "key",
    [
        "change-me-openssl-rand-hex-32",  # .env.example
        "change-me-to-a-64-char-random-hex-string",  # deploy/offline.env.example
        "CHANGE-ME",
    ],
)
@pytest.mark.parametrize("env", ["development", "production"])
def test_the_placeholder_key_is_refused_everywhere(key, env) -> None:
    assert "placeholder" in (_settings(env=env, secret_key=key).secret_key_problem or "")


@pytest.mark.parametrize("key", ["", "a", "dev-insecure-change-me", "short-but-not-dev", "x" * 31])
def test_a_weak_key_is_refused_outside_development(key) -> None:
    assert _settings(env="production", secret_key=key).secret_key_problem
    # A local run may use the built-in key.
    assert (
        _settings(env="development", secret_key="dev-insecure-change-me").secret_key_problem is None
    )


@pytest.mark.parametrize("env", ["prod", "Production", "staging", "live", ""])
def test_an_unknown_environment_gets_the_production_guards(env) -> None:
    s = _settings(env=env, secret_key="dev-insecure-change-me")
    assert s.is_production and s.secret_key_problem


def test_a_good_key_passes() -> None:
    assert _settings(env="production").secret_key_problem is None
    assert _settings(env="test", secret_key="anything").secret_key_problem is None


def test_the_app_does_not_start_on_a_bad_key_or_the_development_vendor_key(monkeypatch) -> None:
    from app import main

    monkeypatch.setattr(main, "get_settings", lambda: _settings(env="prod", secret_key="x" * 8))
    with pytest.raises(RuntimeError, match="RS_SECRET_KEY"):
        create_app()
    from app.config import DEV_VENDOR_PUBLIC_KEY

    dev_vendor = _settings(env="prod", vendor_public_key=DEV_VENDOR_PUBLIC_KEY)
    monkeypatch.setattr(main, "get_settings", lambda: dev_vendor)
    with pytest.raises(RuntimeError, match="RS_VENDOR_PUBLIC_KEY"):
        create_app()
    asked_for = _settings(env="prod", trust_dev_vendor_key=True)
    monkeypatch.setattr(main, "get_settings", lambda: asked_for)
    with pytest.raises(RuntimeError, match="RS_TRUST_DEV_VENDOR_KEY"):
        create_app()
    # With no vendor key at all it starts: nothing verifies, and it runs as Community.
    no_key = _settings(env="prod", vendor_public_key="", trust_dev_vendor_key=False)
    monkeypatch.setattr(main, "get_settings", lambda: no_key)
    create_app()


def test_session_cookies_are_secure_behind_https_unless_told_otherwise() -> None:
    assert _settings(public_url="https://scope.example").secure_cookies is True
    assert _settings(public_url="http://localhost:8080").secure_cookies is False
    assert (
        _settings(public_url="https://scope.example", cookie_secure=False).secure_cookies is False
    )
    assert _settings(public_url="http://lab.internal", cookie_secure=True).secure_cookies is True
    # A compose file hands an unset variable through as an empty string.
    assert _settings(public_url="https://scope.example", cookie_secure="").secure_cookies is True


URL = "postgresql+psycopg://riftscope:{password}@db:5432/riftscope"


@pytest.mark.parametrize("password", ["riftscope", "change-me-strong-db-password", "CHANGE-ME"])
def test_the_published_database_password_is_warned_about_outside_development(password) -> None:
    """compose.yaml used to fall back to ``riftscope``; the offline example
    file holds a placeholder. Both are in the repository."""
    url = URL.format(password=password)
    warning = _settings(env="production", database_url=url).database_password_warning
    assert warning and "example files" in warning
    assert _settings(env="development", database_url=url).database_password_warning is None


@pytest.mark.parametrize(
    "url",
    [
        URL.format(password="4f1c9a7e2b8d4c06a1f3e5d7"),
        "postgresql+psycopg://riftscope@/riftscope?host=/var/run/postgresql",  # no password
        "not a database url",
    ],
)
def test_another_database_password_is_not_judged(url) -> None:
    assert _settings(env="production", database_url=url).database_password_warning is None


def test_the_compose_files_carry_no_database_password_of_their_own() -> None:
    """A fallback in a compose file is a password in the repository."""
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parents[2]
    for name in ("compose.yaml", "deploy/docker-compose.offline.yml"):
        text = (root / name).read_text()
        assert not re.search(r"PASSWORD:-\w", text), name
        assert "mobsf:latest" not in text, name
    assert re.search(r"^RS_DB_PASSWORD=$", (root / ".env.example").read_text(), re.MULTILINE)
