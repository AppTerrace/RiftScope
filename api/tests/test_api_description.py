"""The description of the API (its OpenAPI document and the page that shows
it) is for a signed-in person (app/main.py)."""

from app.rbac import Role


def test_the_api_description_takes_a_sign_in(client, make_user, login) -> None:
    for path in ("/api/openapi.json", "/api/docs"):
        assert client.get(path).status_code == 401, path
    # FastAPI's own addresses for them are not served at all.
    for path in ("/openapi.json", "/docs", "/redoc", "/api/redoc", "/docs/oauth2-redirect"):
        assert client.get(path).status_code == 404, path

    signed_in = login(make_user(Role.CLIENT_VIEWER))
    described = signed_in.get("/api/openapi.json")
    assert described.status_code == 200
    paths = described.json()["paths"]
    assert "/api/auth/login" in paths and len(paths) > 100
    # It does not list itself.
    assert "/api/openapi.json" not in paths and "/api/docs" not in paths
    page = signed_in.get("/api/docs")
    assert page.status_code == 200 and "/api/openapi.json" in page.text
