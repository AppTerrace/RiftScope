"""How the benchmark starts and prepares its targets, and how it signs in to
the RiftScope it runs (tools/benchmark/targets.py, riftscope.py).

Nothing here starts a container or reaches an application: Docker's command
line is recorded, crAPI is a stand-in that answers as the real one was seen
to, and the RiftScope signed in to is this suite's.
"""

from __future__ import annotations

import os
import re
import sys

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from app.main import create_app
from app.rbac import Role
from tests.conftest import PASSWORD

BENCHMARK = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "tools", "benchmark")
)
sys.path.insert(0, BENCHMARK)

import riftscope  # noqa: E402
import targets as apps  # noqa: E402

DIGEST = "@sha256:" + "ab" * 32


def _target(**kw) -> apps.Target:
    return apps.Target(
        **{
            "name": "shop",
            "title": "Shop",
            "kind": "web_app",
            "port": 80,
            "publish": 5999,
            "truth": "shop",
            "image": "example/shop" + DIGEST,
            **kw,
        }
    )


def test_what_stands_beside_a_target_is_started_as_its_file_says(monkeypatch) -> None:
    ran: list[tuple[str, ...]] = []
    monkeypatch.setattr(apps, "_docker", lambda *args, check=True: ran.append(args) or "")
    t = _target(
        env={"MODE": "lab"},
        beside=[
            {
                "name": "db",
                "image": "postgres" + DIGEST,
                "env": {"POSTGRES_DB": "shop"},
                "command": ["postgres", "-c", "max_connections=500"],
            },
            {
                "name": "gateway",
                "image": "example/gateway" + DIGEST,
                "aliases": ["api.shop.example", "chat"],
                "user": "root",
                "restart": True,
            },
        ],
    )
    apps.up(t, "mirror.example")

    runs = [list(args) for args in ran if args[0] == "run"]
    db, gateway, app = runs
    # A side container is reached by its name on the target's own network…
    assert db[db.index("--network") + 1] == "rs-benchmark-shop"
    assert [db[i + 1] for i, a in enumerate(db) if a == "--network-alias"] == ["db"]
    assert "POSTGRES_DB=shop" in db
    # …its image through the mirror, its arguments after the image.
    at = db.index("mirror.example/library/postgres" + DIGEST)
    assert db[at + 1 :] == ["postgres", "-c", "max_connections=500"]
    assert "--restart" not in db and "--user" not in db
    # …and under further names, as another user, started again when it gives up.
    assert [gateway[i + 1] for i, a in enumerate(gateway) if a == "--network-alias"] == [
        "gateway",
        "api.shop.example",
        "chat",
    ]
    assert gateway[gateway.index("--restart") + 1] == "on-failure:20"
    assert gateway[gateway.index("--user") + 1] == "root"
    # Only the application itself is published, and on this host's loopback.
    assert app[app.index("-p") + 1] == "127.0.0.1:5999:80"
    assert not any("-p" in r for r in (db, gateway))


def test_an_application_that_serves_tls_and_is_started_by_a_command(monkeypatch) -> None:
    ran: list[tuple[str, ...]] = []
    monkeypatch.setattr(apps, "_docker", lambda *args, check=True: ran.append(args) or "")
    t = _target(command=["./serve.sh", "--all"], scheme="https", port=8443, base="/suite/")
    apps.up(t)
    app = next(list(args) for args in ran if args[0] == "run")
    assert app[-3:] == ["example/shop" + DIGEST, "./serve.sh", "--all"]
    assert apps.address(t) == "https://127.0.0.1:5999"
    # Its certificate is its own, made in its container: the benchmark's own
    # requests do not verify it on loopback, and do anywhere else.
    made: list[dict] = []
    real = httpx.Client
    monkeypatch.setattr(apps.httpx, "Client", lambda **kw: made.append(kw) or real(**kw))
    for url, verified in (
        ("https://127.0.0.1:5999", False),
        ("https://suite.example", True),
    ):
        t.url = url
        apps._client(t, timeout=1.0).close()
        assert made[-1]["verify"] is verified and made[-1]["trust_env"] is False
    plain = _target(url="http://127.0.0.1:5999")
    apps._client(plain, timeout=1.0).close()
    assert made[-1]["verify"] is True


def test_the_benchmark_suite_is_scanned_as_a_tester_would_set_it_up() -> None:
    suite = next(t for t in apps.load() if t.name == "owasp-benchmark")
    assert suite.scheme == "https" and suite.base == "/benchmark/"
    assert suite.scan_settings == {"accept_invalid_certificate": True}
    assert suite.command and suite.ready_within >= 600
    with pytest.raises(apps.Unusable, match="scheme is http or https"):
        _load_one(suite, scheme="ftp")
    _load_one(suite)  # as it is committed, it loads


def _load_one(t: apps.Target, **changed) -> None:
    """Load a copy of a committed target file with something changed."""
    import tempfile

    with open(os.path.join(BENCHMARK, "targets", f"{t.name}.yaml"), encoding="utf-8") as fh:
        doc = {**yaml.safe_load(fh), **changed}
    with tempfile.TemporaryDirectory() as folder:
        os.mkdir(os.path.join(folder, "targets"))
        with open(os.path.join(folder, "targets", "one.yaml"), "w", encoding="utf-8") as fh:
            yaml.safe_dump(doc, fh)
        here, apps.HERE = apps.HERE, folder
        try:
            apps.load()
        finally:
            apps.HERE = here


def test_a_side_image_that_is_not_pinned_is_refused(monkeypatch, tmp_path) -> None:
    folder = tmp_path / "targets"
    folder.mkdir()
    doc = {
        "name": "shop",
        "title": "Shop",
        "kind": "web_app",
        "port": 80,
        "publish": 5999,
        "truth": "shop",
        "image": "example/shop" + DIGEST,
        "beside": [{"name": "db", "image": "postgres:17"}],
    }
    (folder / "shop.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    monkeypatch.setattr(apps, "HERE", str(tmp_path))
    with pytest.raises(apps.Unusable, match="pin the image of 'db'"):
        apps.load()
    doc["beside"][0]["image"] = "postgres" + DIGEST
    (folder / "shop.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert [t.name for t in apps.load()] == ["shop"]


def test_every_committed_side_image_is_pinned_and_a_slow_target_says_how_long() -> None:
    listed = {t.name: t for t in apps.load()}
    for t in listed.values():
        for side in t.beside:
            assert re.search(r"@sha256:[0-9a-f]{64}$", side["image"]), (t.name, side["name"])
    crapi = listed["crapi"]
    assert crapi.ready_within > apps.Target.ready_within
    # The chatbot is left out, and the name the web server looks up for it is
    # given to a container that is there (see the target file).
    names = {side["name"] for side in crapi.beside}
    assert "crapi-chatbot" not in names
    assert any("crapi-chatbot" in (side.get("aliases") or ()) for side in crapi.beside)


def test_a_target_is_waited_for_as_long_as_it_says(monkeypatch) -> None:
    clock = {"now": 0.0}
    monkeypatch.setattr(apps.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(apps.time, "sleep", lambda s: clock.__setitem__("now", clock["now"] + s))
    asked: list[float] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(clock["now"])
        return httpx.Response(502 if clock["now"] < 300 else 401)

    real = httpx.Client
    monkeypatch.setattr(
        apps.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(answer))
    )
    slow = _target(ready="/up", ready_within=600, url="http://shop.test")
    apps.wait_ready(slow)  # 401 is an answer: it is up
    assert asked[-1] >= 300

    clock["now"] = 0.0
    with pytest.raises(apps.Unusable, match="HTTP 502"):
        apps.wait_ready(_target(ready="/up", url="http://shop.test"))  # 240 seconds by default


class _Crapi:
    """crAPI as far as the benchmark's preparation asks it: answers as the
    pinned images were seen to on 12 Dec 2026."""

    def __init__(self, down_for: int = 0) -> None:
        self.down_for = down_for
        self.users: dict[str, dict] = {}
        self.calls: list[tuple[str, str, str]] = []  # who, method, path

    def mail(self, email: str, vin: str, code: str) -> dict:
        # The body is quoted-printable, with the tags the real mail has.
        body = (
            f'<p>Your vehicle details are:</p>=\r\n<p>VIN: <font color=3D"red">{vin}</font> '
            f'and Pincode: <font color=3D"red">{code}</font>.</p>'
        )
        return {"Raw": {"To": [email], "Data": f"To: {email}\r\n\r\n{body}"}}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        import json

        path, method = request.url.path, request.method
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        who = next((e for e, u in self.users.items() if u["token"] == token), "")
        self.calls.append((who, method, path))
        if self.down_for > 0 and not path.startswith("/mailhog"):
            self.down_for -= 1
            return httpx.Response(502)
        body = json.loads(request.content) if request.content[:1] == b"{" else {}
        if path == "/identity/api/auth/signup":
            if body["email"] in self.users:
                return httpx.Response(403, json={"message": "Email already registered!"})
            n = len(self.users) + 1
            self.users[body["email"]] = {
                **body,
                "token": f"token-{n}",
                "vin": f"{n}GRHK33NXGGS0000{n}",
                "code": f"{n}{n}{n}{n}",
                "vehicles": [],
                "made": [],
            }
            return httpx.Response(200, json={"message": "User registered successfully!"})
        if path == "/identity/api/auth/login":
            user = self.users.get(body["email"])
            if user and user["password"] == body["password"]:
                return httpx.Response(200, json={"token": user["token"], "type": "Bearer"})
            return httpx.Response(401, json={"message": "Invalid Credentials"})
        if path == "/mailhog/api/v2/messages":
            items = [self.mail(e, u["vin"], u["code"]) for e, u in self.users.items()]
            return httpx.Response(200, json={"total": len(items), "items": items})
        if not who:
            return httpx.Response(401, json={"message": "JWT Token required!"})
        user = self.users[who]
        if path == "/identity/api/v2/vehicle/vehicles":
            return httpx.Response(200, json=user["vehicles"])
        if path == "/identity/api/v2/vehicle/add_vehicle":
            if (body["vin"], body["pincode"]) != (user["vin"], user["code"]):
                return httpx.Response(403, json={"message": "Invalid vehicle details"})
            user["vehicles"] = [{"vin": user["vin"], "uuid": f"uuid-of-{who}"}]
            return httpx.Response(200, json={"message": "Vehicle registered successfully"})
        if path == "/workshop/api/merchant/contact_mechanic":
            assert body["vin"] == user["vin"] and body["number_of_repeats"] == 1
            assert body["mechanic_api"].startswith("http://crapi-workshop:8000/")
        user["made"].append(path)
        return httpx.Response(200, json={"id": len(user["made"])})


def _prepared(monkeypatch, crapi: _Crapi) -> apps.Target:
    monkeypatch.setattr(apps.time, "sleep", lambda s: None)
    t = next(t for t in apps.load() if t.name == "crapi")
    t.url = "http://crapi.test"
    with httpx.Client(transport=httpx.MockTransport(crapi)) as http:
        apps.PREPARE[t.prepare](t, http)
    return t


def test_crapi_is_given_two_customers_each_with_something_of_their_own(monkeypatch) -> None:
    crapi = _Crapi(down_for=5)  # its services are not up at once
    t = _prepared(monkeypatch, crapi)

    signed_in_as = [t.login["username"], t.identities[0]["username"]]
    assert list(crapi.users) == signed_in_as
    assert len({u["number"] for u in crapi.users.values()}) == 2
    for email in signed_in_as:
        user = crapi.users[email]
        assert user["password"] in (t.login["secret"], t.identities[0]["secret"])
        # The vehicle that was mailed to this account, and to no other.
        assert user["vehicles"] == [{"vin": user["vin"], "uuid": f"uuid-of-{email}"}]
        assert user["made"] == [
            "/community/api/v2/community/posts",
            "/workshop/api/shop/orders",
            "/workshop/api/merchant/contact_mechanic",
            "/identity/api/v2/user/videos",
        ]
    # Nothing was asked of an address other than the target's.
    assert all(path.startswith(("/identity/", "/community/", "/workshop/", "/mailhog/"))
               for _who, _method, path in crapi.calls)  # fmt: skip


def test_preparing_crapi_again_registers_nobody_twice(monkeypatch) -> None:
    crapi = _Crapi()
    _prepared(monkeypatch, crapi)
    vehicles = {e: list(u["vehicles"]) for e, u in crapi.users.items()}
    crapi.calls.clear()
    _prepared(monkeypatch, crapi)
    assert len(crapi.users) == 2
    assert {e: u["vehicles"] for e, u in crapi.users.items()} == vehicles
    assert not [c for c in crapi.calls if c[2].endswith("/add_vehicle")]


def test_crapi_that_never_signs_an_account_in_is_given_up(monkeypatch) -> None:
    with pytest.raises(apps.Unusable, match="could not be registered"):
        _prepared(monkeypatch, _Crapi(down_for=10_000))


def test_crapis_recorded_sign_in_types_the_account_it_checks_for() -> None:
    t = next(t for t in apps.load() if t.name == "crapi")
    typed = [s["value"] for s in t.login["recorded_login"]["steps"] if s["type"] == "change"]
    assert typed == [t.login["username"], t.login["secret"]]
    assert t.login["logged_in_contains"] == t.login["username"]
    second = t.identities[0]
    assert second["logged_in_contains"] == second["username"] != t.login["username"]
    # The lab's inbox is under the application's address and is kept off.
    assert "/mailhog" in t.excluded_paths


# ── The RiftScope the benchmark runs ─────────────────────────────────────────


@pytest.fixture
def as_this_suite(monkeypatch):
    """riftscope.py's HTTP client, answered by this suite's application."""

    def client(**kw) -> TestClient:
        return TestClient(create_app(), headers=kw.get("headers"))

    monkeypatch.setattr(riftscope.httpx, "Client", client)


# Not made of the account's name or address: a chosen password that is, is
# refused (app/password_policy.py).
CHOSEN = "Orchard-lantern-47-quiet-harbour"


def test_the_reviewer_chooses_a_password_before_the_benchmark_signs_in(
    as_this_suite, make_user
) -> None:
    owner = make_user(Role.ADMIN)
    admin = riftscope.Api("http://testserver", owner.email, PASSWORD)

    reviewer = riftscope.reviewer(admin, CHOSEN)
    # Signed in with a password of its own: nothing is held back.
    assert reviewer.http.get("/api/auth/me").json()["must_change_password"] is False
    assert reviewer.http.get("/api/projects").status_code == 200
    # The password the administrator made the account with no longer signs in.
    with pytest.raises(riftscope.Refused, match="sign-in as"):
        riftscope.Api("http://testserver", riftscope.REVIEWER_EMAIL, f"{CHOSEN}-given")
    # A second run finds the account there and signs in as before.
    again = riftscope.reviewer(admin, CHOSEN)
    assert again.http.get("/api/projects").status_code == 200


def test_an_account_that_has_not_chosen_is_not_run_as(as_this_suite, make_user) -> None:
    owner = make_user(Role.ADMIN)
    admin = riftscope.Api("http://testserver", owner.email, PASSWORD)
    made = admin.http.post(
        "/api/users",
        json={"email": "new@example.test", "name": "New", "role": "Lead", "password": PASSWORD},
    )
    assert made.status_code == 201, made.text
    with pytest.raises(riftscope.Refused, match="must choose a password first"):
        riftscope.Api("http://testserver", "new@example.test", PASSWORD)
    riftscope.choose_password("http://testserver", "new@example.test", PASSWORD, CHOSEN)
    assert riftscope.Api("http://testserver", "new@example.test", CHOSEN)
    # Neither password given: it says so, and changes nothing.
    with pytest.raises(riftscope.Refused, match="first sign-in as"):
        riftscope.choose_password("http://testserver", "new@example.test", "wrong-1", "wrong-2")


def test_a_target_is_given_the_description_its_project_publishes(monkeypatch, tmp_path) -> None:
    """Where an application serves no description of its API, the target file
    may name one kept here; it is read from disk, and nothing is fetched."""
    folder = tmp_path / "targets"
    folder.mkdir()
    doc = {
        "name": "shop",
        "title": "Shop",
        "kind": "web_app",
        "port": 80,
        "publish": 5999,
        "truth": "shop",
        "image": "example/shop" + DIGEST,
        "spec_file": "shop/openapi.json",
    }
    (folder / "shop.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    monkeypatch.setattr(apps, "HERE", str(tmp_path))
    with pytest.raises(apps.Unusable, match="no such file here: shop/openapi.json"):
        apps.load()
    (tmp_path / "shop").mkdir()
    (tmp_path / "shop" / "openapi.json").write_bytes(b'{"openapi": "3.0.1", "paths": {}}')

    def nothing_is_asked(*a, **kw):
        raise AssertionError("a description kept here is not fetched")

    monkeypatch.setattr(apps, "_client", nothing_is_asked)
    (shop,) = apps.load()
    assert apps.served_spec(shop) == b'{"openapi": "3.0.1", "paths": {}}'
    # A served description and a file of one are two answers to one question.
    (folder / "shop.yaml").write_text(
        yaml.safe_dump({**doc, "spec": "/openapi.json"}), encoding="utf-8"
    )
    with pytest.raises(apps.Unusable, match="not both"):
        apps.load()


def test_crapis_description_is_the_published_file_with_its_licence() -> None:
    import hashlib
    import json

    crapi = {t.name: t for t in apps.load()}["crapi"]
    assert crapi.spec == "" and crapi.spec_file == "crapi/openapi.json"
    body = apps.served_spec(crapi)
    with open(os.path.join(BENCHMARK, "crapi", "README.md"), encoding="utf-8") as fh:
        said = fh.read()
    # Kept unchanged: the note beside it names the digest of the file as read.
    assert hashlib.sha256(body).hexdigest() in said
    assert "Apache License" in said
    with open(os.path.join(BENCHMARK, "crapi", "LICENSE.md"), encoding="utf-8") as fh:
        assert "Apache License" in fh.read(400)
    doc = json.loads(body)
    assert doc["openapi"].startswith("3.") and len(doc["paths"]) >= 40
    # The functions the answer key's weaknesses are at are in it.
    assert "/workshop/api/shop/orders/{order_id}" in doc["paths"]
    assert "/identity/api/v2/vehicle/{vehicleId}/location" in doc["paths"]
