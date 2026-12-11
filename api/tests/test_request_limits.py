"""What one request may carry (app/body_limit.py), and values the database
cannot hold."""

import io

import pytest

from app import body_limit
from app.body_limit import MB, limit_for
from app.rbac import Role


def test_every_file_route_has_a_limit_of_its_own_and_the_rest_the_default() -> None:
    from app import documents, staging, uploads
    from app.config import get_settings

    one = "0b0e9d0e-2b6f-4d57-9a55-3c1d0c3c9a11"
    assert limit_for("/api/auth/login") == body_limit.DEFAULT_LIMIT
    assert limit_for(f"/api/targets/{one}/scans") == body_limit.DEFAULT_LIMIT
    assert limit_for(f"/api/uploads/{one}") >= staging.MAX_CHUNK_BYTES
    assert limit_for(f"/api/uploads/{one}") < staging.MAX_CHUNK_BYTES + MB
    apk = get_settings().apk_max_mb * MB
    assert limit_for(f"/api/projects/{one}/apk") >= apk
    assert limit_for(f"/api/targets/{one}/apk") >= apk
    assert limit_for("/api/system/bundles") >= uploads.MAX_BUNDLE_BYTES
    assert limit_for("/api/system/nuclei-templates") >= uploads.MAX_TEMPLATES_BYTES
    for path in (
        f"/api/projects/{one}/roe",
        f"/api/projects/{one}/authorization",
        f"/api/projects/{one}/verify/letter",
        f"/api/targets/{one}/verify/letter",
    ):
        assert documents.MAX_BYTES <= limit_for(path) < 2 * documents.MAX_BYTES
    assert limit_for(f"/api/targets/{one}/specs") >= 15 * MB
    assert limit_for(f"/api/targets/{one}/specs/text") >= 15 * MB
    # A path that only looks like one of them gets no more than the default.
    assert limit_for(f"/api/projects/{one}/apk/extra") == body_limit.DEFAULT_LIMIT
    assert limit_for(f"/api/uploads/{one}/x") == body_limit.DEFAULT_LIMIT


def test_file_routes_are_all_known_to_the_limiter() -> None:
    """A new route that takes a file must be given a limit here, or it is held
    to the default and large uploads to it fail."""
    from fastapi.params import File
    from fastapi.routing import APIRoute

    from tests.test_api_tokens import _all_api_routes

    takes_file = set()
    for route in _all_api_routes():
        assert isinstance(route, APIRoute)
        if any(isinstance(p.field_info, File) for p in route.dependant.body_params):
            takes_file.add("/api" + route.path)
    assert takes_file, "the walk found no file routes"
    small = {p for p in takes_file if limit_for(p.replace("{", "").replace("}", "")) <= 2 * MB}
    # The licence is a small signed file and a report's logo a small picture
    # (512 KB at most, app/report_identity.py); everything else is large.
    assert small == {"/api/system/license", "/api/system/report-identity/logo"}


def test_an_oversized_request_is_refused_before_it_is_read(client, monkeypatch) -> None:
    """No session at all: the answer must be 413 from the declared length, not
    401 after the body was taken."""
    read = []
    real = body_limit.limit_for
    monkeypatch.setattr(body_limit, "limit_for", lambda path: read.append(path) or real(path))
    big = b"x" * (body_limit.DEFAULT_LIMIT + 1)
    r = client.post("/api/auth/login", content=big, headers={"Content-Type": "application/json"})
    assert r.status_code == 413 and "larger than" in r.json()["detail"]
    one = "0b0e9d0e-2b6f-4d57-9a55-3c1d0c3c9a11"
    files = {"file": ("big.pdf", io.BytesIO(b"%PDF" + b"x" * (17 * MB)), "application/pdf")}
    r = client.put(f"/api/projects/{one}/roe", files=files)
    assert r.status_code == 413, r.status_code
    assert read == ["/api/auth/login", f"/api/projects/{one}/roe"]


def test_a_body_longer_than_it_declared_is_cut_off_at_the_limit(client) -> None:
    """Chunked, so there is no Content-Length to judge by."""

    def pieces():
        for _ in range(3):
            yield b"x" * MB

    r = client.post(
        "/api/auth/login", content=pieces(), headers={"Content-Type": "application/json"}
    )
    assert r.status_code == 413, r.text


def test_a_request_within_the_limit_is_untouched(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    padded = {"name": "Acme", "notes": "n" * 1500}
    assert client.post("/api/organizations", json=padded).status_code == 201


@pytest.mark.parametrize("field", ["name", "notes"])
def test_a_nul_character_is_a_client_error_not_a_crash(client, make_user, login, field) -> None:
    login(make_user(Role.ADMIN))
    body = {"name": "Acme", "notes": ""}
    body[field] = "bad\x00value"
    r = client.post("/api/organizations", json=body)
    assert r.status_code == 422, r.text
    # And without a session: the sign-in form takes text from anyone.
    r = client.post("/api/auth/login", json={"email": "a\x00@b.c", "password": "x"})
    assert r.status_code in (401, 422), r.text
