"""A password someone chooses is checked against common passwords, simple
patterns, words that are easy to guess here, and whatever lists the operator
installed, without a network (ASVS 5.0.0 V6.1.2, V6.2.4, V6.2.11, V6.2.12;
roadmap package P1-10). Length and exact comparison are held here too
(V6.2.1, V6.2.8, V6.2.9)."""

from __future__ import annotations

import hashlib
import socket

import pytest
from fastapi.testclient import TestClient

from app import password_policy, seed
from app.config import get_settings
from app.main import create_app
from app.rbac import Role
from app.security import MIN_PASSWORD_LENGTH
from tests.conftest import PASSWORD

GOOD = "plum-kettle-orbit-71"


@pytest.fixture
def lists(tmp_path, monkeypatch):
    """A directory of installed lists, as RS_PASSWORD_LIST_DIR names one."""
    monkeypatch.setattr(get_settings(), "password_list_dir", str(tmp_path))
    return tmp_path


def _sha1(text: str) -> str:
    return hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest().upper()


# ---------------------------------------------------------------- the check itself


@pytest.mark.parametrize(
    "password",
    [
        "passwordpassword",
        "Password2026!!",
        "p4ssw0rd!!!!!",
        "Welcome-Welcome-1",
        "correct horse battery staple",
        "1q2w3e4r5t6y",
        "new-password-12345",
        "sayangku12345",
        "SummerWinter2024",
    ],
)
def test_a_common_password_is_refused_however_it_is_dressed(password: str) -> None:
    assert password_policy.problem(password) == password_policy.COMMON


@pytest.mark.parametrize(
    "password",
    [
        "aaaaaaaaaaaa",
        "abcabcabcabc",
        "zQ9!zQ9!zQ9!",
        "123456789012",
        "abcdefghijkl",
        "qwertyuiopasdfghjkl",
        "1qaz2wsx3edc",
        "mnbvcxzlkjhgfdsa",
    ],
)
def test_a_pattern_is_refused(password: str) -> None:
    assert password_policy.problem(password) == password_policy.PATTERN


def test_words_that_are_easy_to_guess_here_are_refused(monkeypatch) -> None:
    who = {"email": "jane.doe@acme-labs.example", "name": "Jane Doe"}
    for password in (
        "RiftScope2026!",
        "riftscopexkqzv",
        "jane.doe12345",
        "JaneDoe-2026-!!",
        "acme-labs-2026",
    ):
        assert password_policy.problem(password, **who) == password_policy.CONTEXT, password
    # The same letters are nobody's name for another account.
    assert password_policy.problem("jane.doe12345", email="li@example.test") is None
    # A context word inside a password that has enough beside it is no reason.
    assert password_policy.problem("riftscope-purple-walrus-42", **who) is None

    # The operator's own words, and the installation's host name.
    monkeypatch.setattr(get_settings(), "password_context_words", "Northwind, Rotterdam")
    monkeypatch.setattr(get_settings(), "public_url", "https://scans.northwind.example")
    assert password_policy.problem("Northwind-2026!!") == password_policy.CONTEXT
    assert password_policy.problem("rotterdam123456") == password_policy.CONTEXT
    assert password_policy.problem("Scans-Northwind-1") == password_policy.CONTEXT


@pytest.mark.parametrize(
    "password",
    [
        PASSWORD,
        GOOD,
        "x7#Lm2pQ9vRt",
        "long passphrase of many words",
        "the-rain-in-spain-1",
        # No rule about kinds of character: all lower case, all digits that are
        # no pattern, or other scripts.
        "tidemarkovercoat",
        "839201746502",
        "пароль-из-многих-слов",
        "ひみつのあいことばですよ",
    ],
)
def test_a_password_that_is_none_of_those_is_taken_whatever_it_is_made_of(password: str) -> None:
    assert password_policy.problem(password, email="jane.doe@example.test", name="Jane") is None


def test_the_shipped_list_says_where_it_comes_from() -> None:
    text = password_policy._BUILT_IN.read_text(encoding="utf-8")
    assert "written for RiftScope by its authors" in text
    assert "No entry was copied from a" in text
    entries, words = password_policy._built_in()
    assert len(entries) > 150 and "password" in words and "1q2w3e4r5t6y" in entries


# ---------------------------------------------------------------- installed lists


def test_an_installed_list_of_passwords_is_used(lists) -> None:
    assert password_policy.problem(GOOD) is None
    (lists / "top.txt").write_text(f"hunter2\n{GOOD.upper()}\n\nsomething else\n", encoding="utf-8")
    # Looked up without regard to case.
    assert password_policy.problem(GOOD) == password_policy.COMMON
    assert password_policy.problem("plum-kettle-orbit-72") is None
    assert password_policy.installed_lists() == [
        {"file": "top.txt", "kind": "passwords", "entries": 3}
    ]
    # Taken away again, it is no longer used: nothing is cached past the file.
    (lists / "top.txt").unlink()
    assert password_policy.problem(GOOD) is None


def test_an_installed_list_of_breached_hashes_is_searched_where_it_lies(lists) -> None:
    breached = [f"breached-password-{i:04d}" for i in range(500)] + [GOOD]
    lines = sorted(f"{_sha1(p)}:{i + 1}" for i, p in enumerate(breached))
    (lists / "pwned-sha1-ordered.txt").write_text("\n".join(lines) + "\n", encoding="ascii")

    assert password_policy.installed_lists() == [
        {"file": "pwned-sha1-ordered.txt", "kind": "hashes", "entries": None}
    ]
    assert password_policy.problem(GOOD) == password_policy.BREACHED
    path = str(lists / "pwned-sha1-ordered.txt")
    # Every line is found, the first and the last too, and nothing else is.
    assert all(password_policy._in_hash_file(path, p) for p in breached)
    assert not any(password_policy._in_hash_file(path, f"not-breached-{i}") for i in range(300))
    # A file of hashes without counts, in lower case, with Windows line ends.
    plain = sorted(_sha1(p).lower() for p in breached[:50])
    (lists / "plain.txt").write_bytes(("\r\n".join(plain) + "\r\n").encode("ascii"))
    other = str(lists / "plain.txt")
    assert all(password_policy._in_hash_file(other, p) for p in breached[:50])
    assert not password_policy._in_hash_file(other, breached[60])


def test_checking_a_password_opens_no_connection(lists, monkeypatch) -> None:
    """An installation with no way out checks the same passwords: the check
    reads files and nothing else."""
    (lists / "top.txt").write_text("hunter2\n", encoding="utf-8")

    def refuse(*args, **kwargs):
        raise AssertionError("the password check tried to open a connection")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    assert password_policy.problem("Password2026!!") == password_policy.COMMON
    assert password_policy.problem(GOOD) is None
    assert password_policy.lists_problem() is None


def test_a_list_that_cannot_be_read_stops_the_api_at_start(lists) -> None:
    (lists / "broken.txt").write_bytes(b"\xff\xfe\x00not text\n")
    said = password_policy.lists_problem()
    assert said is not None and "RS_PASSWORD_LIST_DIR" in said and "cannot be read" in said
    with pytest.raises(RuntimeError, match="RS_PASSWORD_LIST_DIR"):
        create_app()
    (lists / "broken.txt").unlink()
    assert password_policy.lists_problem() is None
    create_app()


def test_no_directory_is_no_list(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(get_settings(), "password_list_dir", str(tmp_path / "not-there"))
    assert password_policy.lists_problem() is None and password_policy.installed_lists() == []
    assert password_policy.problem(GOOD) is None


# ---------------------------------------------------------------- where a password is chosen


def test_changing_to_a_weak_password_is_refused_with_the_reason(
    client: TestClient, make_user, login, lists, db
) -> None:
    user = make_user(email="jane.doe@example.test")
    user.name = "Jane Doe"
    db.commit()
    login(user)

    def change(new: str):
        return client.post(
            "/api/auth/password", json={"current_password": PASSWORD, "new_password": new}
        )

    for new, reason in (
        ("Password2026!!", password_policy.COMMON),
        ("qwertyuiopasdfghjkl", password_policy.PATTERN),
        ("jane.doe12345", password_policy.CONTEXT),
    ):
        r = change(new)
        assert r.status_code == 400 and r.json()["detail"] == reason, new
    (lists / "pwned.txt").write_text(f"{_sha1(GOOD)}:12\n", encoding="ascii")
    r = change(GOOD)
    assert r.status_code == 400 and r.json()["detail"] == password_policy.BREACHED
    # The old password still signs in: nothing was changed by the refusals.
    assert change("plum-kettle-orbit-72").status_code == 204


def test_an_administrator_cannot_give_an_account_a_weak_password(
    client: TestClient, make_user, login
) -> None:
    login(make_user(Role.ADMIN))

    def create(password: str):
        return client.post(
            "/api/users",
            json={
                "email": "tom.reyes@example.test",
                "name": "Tom Reyes",
                "role": "Tester",
                "password": password,
            },
        )

    weak = create("TomReyes-2026!")
    assert weak.status_code == 422 and weak.json()["detail"] == password_policy.CONTEXT
    assert create("passwordpassword").json()["detail"] == password_policy.COMMON
    assert create(GOOD).status_code == 201


def test_the_first_administrator_does_not_start_on_a_weak_password(monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "admin_email", "admin@riftscope.local")
    for weak in ("Password2026!!", "administrator1", "qwertyuiopasdf"):
        monkeypatch.setattr(s, "admin_password", weak)
        assert seed.given_password() is None, weak
    monkeypatch.setattr(s, "admin_password", GOOD)
    assert seed.given_password() == GOOD


# ---------------------------------------------------------------- length and exactness


def test_a_password_is_at_least_twelve_characters_and_may_be_far_longer(
    client: TestClient, make_user, login
) -> None:
    user = make_user()
    login(user)

    def change(current: str, new: str):
        return client.post(
            "/api/auth/password", json={"current_password": current, "new_password": new}
        )

    assert MIN_PASSWORD_LENGTH == 12
    assert change(PASSWORD, "plum-kettle").status_code == 422  # eleven
    # 88 characters, spaces and all.
    long = (
        "plum kettle orbit lantern meadow copper violin harbor thistle quartz ember saddle walnut"
    )
    assert len(long) > 64 and change(PASSWORD, long).status_code == 204
    again = TestClient(create_app())
    again.headers["X-RiftScope-CSRF"] = "1"
    assert (
        again.post("/api/auth/login", json={"email": user.email, "password": long}).status_code
        == 200
    )
    # Longer than anything a person types is refused before it is hashed.
    assert change(long, "x" * 1025).status_code == 422


def test_a_password_is_compared_exactly_as_it_was_typed(client: TestClient, make_user, db) -> None:
    """Looked up without regard to case when it is chosen; never when it is
    used: another case, a space more or a space less is another password."""
    from app.security import hash_password

    exact = "Plum Kettle Orbit 71 "
    user = make_user()
    user.password_hash = hash_password(exact)
    db.commit()
    for near in (exact.lower(), exact.upper(), exact.strip(), exact + " ", " " + exact):
        r = client.post("/api/auth/login", json={"email": user.email, "password": near})
        assert r.status_code == 401, repr(near)
    assert (
        client.post("/api/auth/login", json={"email": user.email, "password": exact}).status_code
        == 200
    )


# ---------------------------------------------------------------- said, and shown


def test_the_system_check_says_what_is_installed(db, lists) -> None:
    from app import system_check

    def check() -> dict:
        (found,) = [c for c in system_check.run(db)["checks"] if c["key"] == "password_lists"]
        return found

    nothing = check()
    assert nothing["state"] == "warning"
    assert "No list of common or breached passwords is installed" in nothing["says"]
    assert "Nothing is fetched" in nothing["fix"]
    (lists / "top.txt").write_text("hunter2\nletmein123\n", encoding="utf-8")
    (lists / "pwned.txt").write_text(f"{_sha1('x')}:3\n", encoding="ascii")
    there = check()
    assert there["state"] == "ok"
    assert "pwned.txt (hashes)" in there["says"] and "top.txt (2 passwords)" in there["says"]


def test_the_guide_lists_the_words_and_the_stack_hands_the_settings_on() -> None:
    """ASVS V6.1.2 asks for the context words to be written down."""
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    guide = re.sub(r"\s+", " ", (root / "docs" / "guide" / "install.md").read_text("utf-8"))
    section = guide[guide.index("## Passwords") : guide.index("## Keys")]
    for said in (
        "at least 12 characters and at most 1024",
        "The list is: `riftscope`, `appterrace`, the parts of the host name in "
        "`RS_PUBLIC_URL`, the account's own address and name, and the words you add in "
        "**`RS_PASSWORD_CONTEXT_WORDS`**",
        "**`RS_PASSWORD_LIST_DIR`**",
        "RiftScope fetches no list and asks no service about a password",
        "It was written for RiftScope by its authors, not copied from a published list",
    ):
        assert said in section, said
    assert {"riftscope", "appterrace"} <= password_policy.context_words()
    for name in ("compose.yaml", "deploy/docker-compose.coolify.yml"):
        compose = (root / name).read_text(encoding="utf-8")
        assert "RS_PASSWORD_CONTEXT_WORDS:" in compose and "RS_PASSWORD_LIST_DIR:" in compose, name
    for name in (".env.example", "deploy/offline.env.example"):
        assert "RS_PASSWORD_CONTEXT_WORDS=" in (root / name).read_text(encoding="utf-8"), name
