"""A description of an API, read properly (app/specs/parsers.py): where its
functions are under the target, what a description written for people says of
them, what kind of file it is, how much of it was kept, and how long reading
it may take."""

import contextlib
import json
import time
import uuid

import pytest

from app.rbac import Role
from app.specs import budget
from app.specs.parsers import (
    MAX_PARSED_FUNCTIONS,
    SpecParseError,
    Where,
    _postman_raw_url,
    detect_and_parse,
    parse_prose,
    read,
    under_target,
)

TARGET = Where("api.example.test", "")


def _fns(parsed) -> dict:
    return {(f.method, f.path): f for f in parsed.functions}


def _params(fn) -> dict:
    return {(p["name"], p["in"]): p for p in fn.params}


# ── Where a description's functions are (servers, basePath) ──────────────────


def _openapi(servers=None, **more) -> bytes:
    doc = {
        "openapi": "3.0.0",
        "paths": {"/Products": {"get": {}}, "/Users/{id}": {"get": {}}},
        **more,
    }
    if servers is not None:
        doc["servers"] = servers
    return json.dumps(doc).encode()


def test_a_server_path_is_joined_to_each_function_s_own() -> None:
    parsed = read("api.json", "", _openapi([{"url": "https://api.example.test/api"}]), where=TARGET)
    assert set(_fns(parsed)) == {("GET", "/api/Products"), ("GET", "/api/Users/{id}")}
    assert parsed.warnings == []  # the server is the target: nothing to say


def test_a_base_path_the_target_s_own_base_url_ends_in_is_not_said_twice() -> None:
    data = _openapi([{"url": "https://api.example.test/api"}])
    at_api = read("api.json", "", data, where=Where("api.example.test", "/api"))
    assert set(_fns(at_api)) == {("GET", "/Products"), ("GET", "/Users/{id}")}
    # A target registered deeper than the server holds the server's path too…
    deeper = read("api.json", "", data, where=Where("api.example.test", "/shop/api"))
    assert ("GET", "/Products") in _fns(deeper) and deeper.warnings == []
    # …and one registered above it gets what is left of the server's path.
    v1 = _openapi([{"url": "/api/v1"}])
    above = read("api.json", "", v1, where=Where("api.example.test", "/api"))
    assert ("GET", "/v1/Products") in _fns(above) and above.warnings == []


def test_the_host_of_a_description_is_never_taken_and_a_foreign_one_is_said() -> None:
    parsed = read(
        "api.json", "", _openapi([{"url": "http://staging.other.test:3000/api"}]), where=TARGET
    )
    fns = _fns(parsed)
    # The path is kept; nothing of the host is in any function.
    assert set(fns) == {("GET", "/api/Products"), ("GET", "/api/Users/{id}")}
    assert not any("other.test" in f.path or "other.test" in f.name for f in fns.values())
    (warning,) = parsed.warnings
    assert "staging.other.test" in warning and "not the target's (api.example.test)" in warning
    assert "every function is asked of the target" in warning


def test_of_several_servers_the_target_s_own_is_the_one_applied() -> None:
    servers = [
        {"url": "https://sandbox.other.test/sandbox"},
        {"url": "https://api.example.test/v2"},
    ]
    parsed = read("api.json", "", _openapi(servers), where=TARGET)
    assert ("GET", "/v2/Products") in _fns(parsed) and parsed.warnings == []


def test_server_variables_take_their_defaults_and_a_nearer_server_wins() -> None:
    doc = {
        "openapi": "3.1.0",
        "servers": [
            {
                "url": "{scheme}://{host}/{base}",
                "variables": {"scheme": {"default": "https"}, "base": {"default": "rest"}},
            }
        ],
        "paths": {
            "/a": {"get": {}},
            "/b": {
                "servers": [{"url": "/files"}],
                "get": {},
                "post": {"servers": [{"url": "/up"}]},
            },
        },
    }
    parsed = read("api.json", "", json.dumps(doc).encode(), where=TARGET)
    assert set(_fns(parsed)) == {("GET", "/rest/a"), ("GET", "/files/b"), ("POST", "/up/b")}
    # "{host}" was given no value: it is nobody's host, and nothing is said of it.
    assert parsed.warnings == []


def test_swagger_2_host_and_base_path_are_applied_the_same_way() -> None:
    doc = {
        "swagger": "2.0",
        "host": "legacy.other.test:8443",
        "basePath": "/v1/",
        "paths": {"/pets": {"get": {}}},
    }
    parsed = read("api.json", "", json.dumps(doc).encode(), where=TARGET)
    assert set(_fns(parsed)) == {("GET", "/v1/pets")}
    assert "legacy.other.test" in parsed.warnings[0]
    same_host = dict(doc, host="api.example.test")
    assert read("api.json", "", json.dumps(same_host).encode(), where=TARGET).warnings == []


def test_a_base_path_that_does_not_fit_the_target_s_is_kept_and_said() -> None:
    parsed = read(
        "api.json", "", _openapi([{"url": "/api"}]), where=Where("api.example.test", "/v2")
    )
    assert ("GET", "/api/Products") in _fns(parsed)
    assert any("does not fit the path of the target's base URL (/v2)" in w for w in parsed.warnings)
    assert under_target("/api", "") == ("/api", False)
    assert under_target("", "/app") == ("", True)  # an API at the root, a target under /app


def test_a_description_without_servers_is_read_as_it_always_was() -> None:
    parsed = read("api.json", "", _openapi(), where=Where("api.example.test", "/api"))
    assert set(_fns(parsed)) == {("GET", "/Products"), ("GET", "/Users/{id}")}
    assert parsed.warnings == []


# ── A description written for people ─────────────────────────────────────────

JUICE = """# Juice Shop

## Products
GET /rest/products/search?q=apple - search the products
GET /api/Products/:id

## Administration and misc
GET /rest/admin/application-version
GET /rest/admin/application-configuration
GET /api/Challenges
GET /ftp
GET /redirect?to=https://github.com/juice-shop/juice-shop
DELETE /api/Users/:id - remove a user (admin only)

### GET /rest/memories
The photo wall, shown to every visitor.

### GET /api/Feedbacks/<int:id>

Role: admin
"""


def test_endpoints_written_as_headings_are_read() -> None:
    fns = _fns(read("spec.md", "", b"# API\n\n### GET /users/{id}\nOne user.\n\n### POST /users\n"))
    assert set(fns) == {("GET", "/users/{id}"), ("POST", "/users")}
    one = fns[("GET", "/users/{id}")]
    assert one.business_rules == "One user." and one.source_section == "API"
    assert _params(one) == {("id", "path"): {"name": "id", "in": "path", "required": True}}


def test_query_names_are_kept_with_what_they_were_written_with() -> None:
    fns = _fns(read("spec.md", "", JUICE.encode()))
    search = fns[("GET", "/rest/products/search")]
    assert _params(search)[("q", "query")] == {
        "name": "q", "in": "query", "required": False, "example": "apple"
    }  # fmt: skip
    assert ("to", "query") in _params(fns[("GET", "/redirect")])
    # A parameter that names a secret keeps no example; a placeholder is not one.
    odd = _fns(read("s.md", "", b"GET /export?token=abc123&format={fmt}&page=2"))
    params = _params(odd[("GET", "/export")])
    assert "example" not in params[("token", "query")]
    assert "example" not in params[("format", "query")]
    assert params[("page", "query")]["example"] == "2"


def test_colon_and_angle_placeholders_become_braces() -> None:
    fns = _fns(read("spec.md", "", JUICE.encode()))
    assert ("GET", "/api/Products/{id}") in fns and ("GET", "/api/Feedbacks/{id}") in fns
    assert _params(fns[("GET", "/api/Products/{id}")])[("id", "path")]["required"] is True
    # Only a whole segment is a placeholder: a name with a colon in it is a name.
    verb = _fns(read("s.md", "", b"POST /v1/files:upload\nGET /a/<b>/c/:d/e"))
    assert set(verb) == {("POST", "/v1/files:upload"), ("GET", "/a/{b}/c/{d}/e")}
    # Markup after an address is not part of it.
    html = _fns(read("s.md", "", b"<code>GET /users</code> and <b>GET /orders/<id></b>"))
    assert set(html) == {("GET", "/users"), ("GET", "/orders/{id}")}


def test_a_full_address_keeps_its_path_and_its_host_is_reported() -> None:
    text = (
        b"GET https://api.example.test/v1/users\nPOST https://partner.other.test:8443/hooks?x=1\n"
    )
    parsed = read("spec.md", "", text, where=TARGET)
    assert set(_fns(parsed)) == {("GET", "/v1/users"), ("POST", "/hooks")}
    (warning,) = parsed.warnings
    assert "partner.other.test" in warning and "api.example.test:" not in warning
    assert not any("other.test" in f.path for f in parsed.functions)
    # Credentials written into an address are not kept anywhere.
    secret = read("spec.md", "", b"GET https://user:hunter2@api.example.test/private", where=TARGET)
    (fn,) = secret.functions
    assert fn.path == "/private" and "hunter2" not in json.dumps(fn.__dict__, default=str)
    assert secret.warnings == []
    # Without a target to compare with, every host seen is reported.
    assert "api.example.test" in read("spec.md", "", text).warnings[0]


def test_a_role_is_never_taken_from_the_section_heading() -> None:
    """The five false Highs of the review: everything under "Administration
    and misc" was read as the administrator's."""
    fns = _fns(read("spec.md", "", JUICE.encode()))
    for path in (
        "/rest/admin/application-version",
        "/rest/admin/application-configuration",
        "/api/Challenges",
        "/ftp",
        "/redirect",
        "/rest/memories",
    ):
        assert fns[("GET", path)].role_required == "", path
    # The section is still where they came from.
    assert fns[("GET", "/ftp")].source_section == "Administration and misc"


def test_a_role_is_taken_from_the_function_s_own_line_or_its_own_block() -> None:
    fns = _fns(read("spec.md", "", JUICE.encode()))
    # Its own line says so.
    assert fns[("DELETE", "/api/Users/{id}")].role_required == "admin"
    # Its own block says so, on a line that is about who may call.
    assert fns[("GET", "/api/Feedbacks/{id}")].role_required == "admin"
    more = _fns(
        read(
            "s.md",
            "",
            b"### GET /me\n\n#### Authorization\nA signed-in user.\n\n"
            b"### GET /status\nAccess: public\n\n"
            b"### GET /orders\nAccess tokens are returned to administrators elsewhere.\n\n"
            b"### POST /login\nLog in with an e-mail address and a password.\n",
        )
    )
    assert more[("GET", "/me")].role_required == "authenticated"
    assert more[("GET", "/status")].role_required == "public"
    # A sentence that merely holds the word is not a statement of who may call.
    assert more[("GET", "/orders")].role_required == ""
    # The way in is not behind itself.
    assert more[("POST", "/login")].role_required == ""


def test_a_heading_after_a_function_on_a_plain_line_ends_its_block() -> None:
    text = b"GET /a - list\n\n## Authentication\nAdmin only for everything below.\n\nGET /b\n"
    fns = _fns(read("s.md", "", text))
    assert fns[("GET", "/a")].role_required == "" and fns[("GET", "/b")].role_required == ""
    assert fns[("GET", "/b")].source_section == "Authentication"


def test_a_table_of_endpoints_reads_its_role_column() -> None:
    text = (
        "| Method | Path | Description | Role |\n|---|---|---|---|\n"
        "| GET | /api/admin/stats | numbers for the dashboard | |\n"
        "| POST | /api/payouts | pay a seller | admin |\n"
    )
    fns = _fns(read("s.md", "", text.encode()))
    # "admin" in a path is a name, not a statement.
    assert fns[("GET", "/api/admin/stats")].role_required == ""
    assert fns[("POST", "/api/payouts")].role_required == "admin"


# ── A request body, stated in prose ──────────────────────────────────────────

REGISTER = """### POST /api/Users
Registers an account.

#### Request body

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| email | string | yes | the address to sign in with |
| password | string | yes | at least eight characters |
| quantity | integer | no | |
| tags | string[] | no | |

```json
{"email": "a@example.test", "password": "hunter22", "profile": {"city": "Bandung"}}
```

#### Response

```json
{"id": 7, "role": "admin"}
```

### GET /api/Users/{id}

| Parameter | Type | In | Required |
|---|---|---|---|
| id | integer | path | yes |
| expand | string | query | no |

```json
{"id": 7, "email": "a@example.test"}
```
"""


def test_a_table_of_fields_and_a_json_example_state_the_body() -> None:
    fns = _fns(read("spec.md", "", REGISTER.encode()))
    body = _params(fns[("POST", "/api/Users")])
    assert body[("email", "body")] == {
        "name": "email", "in": "body", "required": True, "type": "string"
    }  # fmt: skip
    # A secret is kept as a field and without its example.
    assert body[("password", "body")]["secret"] is True
    assert "example" not in body[("password", "body")]
    assert body[("quantity", "body")]["type"] == "integer"
    assert body[("quantity", "body")]["required"] is False
    assert body[("tags", "body")]["type"] == "array"
    # What only the example shows is taken from it, with the type it was given.
    assert body[("profile.city", "body")]["type"] == "string"
    # The answer's example is not the request's.
    assert ("id", "body") not in body and ("role", "body") not in body


def test_a_function_that_reads_is_given_no_body() -> None:
    fns = _fns(read("spec.md", "", REGISTER.encode()))
    got = _params(fns[("GET", "/api/Users/{id}")])
    assert set(got) == {("id", "path"), ("expand", "query")}
    assert not any(where in ("body", "form") for _name, where in got)


def test_a_request_shown_in_a_code_block_is_its_function_s() -> None:
    text = (
        "### PUT /api/BasketItems/{id}\n\n```http\nPUT /api/BasketItems/1\n"
        'Content-Type: application/json\n\n{"quantity": 5}\n```\n\n'
        "### POST /api/Feedbacks\n\n```\ncurl -X POST https://api.example.test/api/Feedbacks "
        '-d \'{"comment": "nice", "rating": 5}\'\n```\n'
    )
    parsed = read("spec.md", "", text.encode(), where=TARGET)
    fns = _fns(parsed)
    # The request with a real id is the function with the placeholder, not another.
    assert set(fns) == {("PUT", "/api/BasketItems/{id}"), ("POST", "/api/Feedbacks")}
    assert _params(fns[("PUT", "/api/BasketItems/{id}")])[("quantity", "body")]["type"] == "integer"
    assert ("rating", "body") in _params(fns[("POST", "/api/Feedbacks")])
    assert parsed.warnings == []


def test_a_stated_body_reaches_a_focus_plan(client, make_user, login, make_target, db) -> None:
    """…so that the classes which need a stated body can run on a prose
    description: the plan of a scan scoped to the function carries its fields."""
    from app.scanning import api_attacks, focus

    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    r = client.post(
        f"/api/targets/{target.id}/specs/text", json={"filename": "spec.md", "content": REGISTER}
    )
    assert r.status_code == 201, r.text
    spec = r.json()
    assert client.post(f"/api/specs/{spec['id']}/approve", json={}).status_code == 200
    ids = [uuid.UUID(f["id"]) for f in spec["functions"]]
    scoped = focus.focus_scope_endpoints(db, target, ids)
    users = next(e for e in scoped if e["path"] == "/api/Users")
    assert {f["name"] for f in users["bodies"]["POST"]} >= {"email", "password", "quantity"}
    fn = next(f for f in api_attacks.functions_of(scoped) if f.method == "POST")
    assert {f.name for f in fn.body} >= {"email", "quantity"}
    # Its twin: the same function without a stated body has none to attack with.
    bare = client.post(
        f"/api/targets/{target.id}/specs/text",
        json={"filename": "bare.md", "content": "POST /api/Orders - place an order"},
    ).json()
    client.post(f"/api/specs/{bare['id']}/approve", json={})
    scoped = focus.focus_scope_endpoints(db, target, [uuid.UUID(bare["functions"][0]["id"])])
    assert scoped[0]["bodies"] == {}


# ── Multipart and XML bodies, and security schemes ───────────────────────────

BODIES = {
    "openapi": "3.0.0",
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
            "apiKey": {"type": "apiKey", "in": "header", "name": "X-Api-Key"},
            "oauth": {"type": "oauth2", "flows": {}},
        },
        "schemas": {
            "Order": {
                "type": "object",
                "required": ["id", "ship"],
                "properties": {
                    "id": {"type": "integer", "xml": {"attribute": True}},
                    "item": {"type": "string"},
                    "internal": {"type": "string", "readOnly": True},
                    "ship": {
                        "type": "object",
                        "required": ["city"],
                        "properties": {"city": {"type": "string"}, "zip": {"type": "string"}},
                    },
                    "lines": {
                        "type": "array",
                        "xml": {"wrapped": True},
                        "items": {"type": "integer", "xml": {"name": "line"}},
                    },
                },
            }
        },
    },
    "security": [{"bearerAuth": []}],
    "paths": {
        "/upload": {
            "post": {
                "security": [{"apiKey": []}, {"oauth": ["files:write"]}],
                "requestBody": {
                    "content": {
                        "multipart/form-data": {
                            "schema": {
                                "type": "object",
                                "required": ["file"],
                                "properties": {
                                    "file": {"type": "string", "format": "binary"},
                                    "note": {"type": "string", "maxLength": 80},
                                },
                            }
                        }
                    }
                },
            }
        },
        "/orders": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/xml": {"schema": {"$ref": "#/components/schemas/Order"}}
                    }
                }
            }
        },
        "/open": {"get": {"security": []}},
    },
}


def test_a_multipart_form_keeps_its_parts_as_fields() -> None:
    fns = _fns(read("api.json", "", json.dumps(BODIES).encode()))
    upload = fns[("POST", "/upload")]
    parts = _params(upload)
    assert parts[("file", "multipart")] == {
        "name": "file", "in": "multipart", "required": True, "type": "string", "format": "binary"
    }  # fmt: skip
    assert parts[("note", "multipart")]["max_length"] == 80
    assert upload.request == {"kind": "multipart", "media": "multipart/form-data"}
    # Not a JSON property and not a form field: the engine writes no body of
    # another kind from them.
    assert not any(p["in"] in ("body", "form") for p in upload.params)


def test_an_xml_body_is_kept_as_a_template_with_its_leaves_as_fields() -> None:
    order = _fns(read("api.json", "", json.dumps(BODIES).encode()))[("POST", "/orders")]
    fields = _params(order)
    assert set(fields) == {
        ("@id", "xml"), ("item", "xml"), ("ship.city", "xml"), ("ship.zip", "xml"), ("lines", "xml")
    }  # fmt: skip
    assert fields[("@id", "xml")]["type"] == "integer" and fields[("@id", "xml")]["required"]
    assert fields[("ship.city", "xml")]["required"] and not fields[("ship.zip", "xml")]["required"]
    assert order.request["kind"] == "xml" and order.request["media"] == "application/xml"
    assert order.request["template"] == (
        '<Order id="{{@id}}">\n'
        "  <item>{{item}}</item>\n"
        "  <ship>\n"
        "    <city>{{ship.city}}</city>\n"
        "    <zip>{{ship.zip}}</zip>\n"
        "  </ship>\n"
        "  <lines>\n"
        "    <line>{{lines}}</line>\n"
        "  </lines>\n"
        "</Order>"
    )
    assert "internal" not in order.request["template"]  # the server's to write


def test_swagger_2_and_postman_keep_multipart_parts_too() -> None:
    swagger = {
        "swagger": "2.0",
        "paths": {
            "/avatar": {
                "post": {
                    "consumes": ["multipart/form-data"],
                    "parameters": [
                        {"name": "image", "in": "formData", "type": "file", "required": True},
                        {"name": "caption", "in": "formData", "type": "string"},
                    ],
                }
            },
            "/login": {
                "post": {"parameters": [{"name": "user", "in": "formData", "type": "string"}]}
            },
        },
    }
    fns = _fns(read("api.json", "", json.dumps(swagger).encode()))
    assert _params(fns[("POST", "/avatar")])[("image", "multipart")]["format"] == "binary"
    assert ("caption", "multipart") in _params(fns[("POST", "/avatar")])
    # A plain form stays a form.
    assert ("user", "form") in _params(fns[("POST", "/login")])
    collection = {
        "info": {"name": "x"},
        "item": [
            {
                "name": "send",
                "request": {
                    "method": "POST",
                    "url": "{{base}}/send",
                    "auth": {"type": "bearer"},
                    "body": {
                        "mode": "formdata",
                        "formdata": [
                            {"key": "doc", "type": "file", "src": "a.pdf"},
                            {"key": "to", "type": "text", "value": "ops"},
                        ],
                    },
                },
            }
        ],
    }
    (send,) = read("c.json", "", json.dumps(collection).encode()).functions
    assert _params(send)[("doc", "multipart")]["format"] == "binary"
    assert _params(send)[("to", "multipart")]["example"] == "ops"
    assert send.security == [{"name": "bearer", "kind": "http bearer"}]


def test_the_security_scheme_a_function_asks_for_is_recorded_and_its_role_unchanged() -> None:
    fns = _fns(read("api.json", "", json.dumps(BODIES).encode()))
    assert fns[("POST", "/orders")].security == [{"name": "bearerAuth", "kind": "http bearer"}]
    assert fns[("POST", "/upload")].security == [
        {"name": "apiKey", "kind": "apiKey header"},
        {"name": "oauth", "kind": "oauth2"},
    ]
    assert fns[("GET", "/open")].security == []
    # The role is inferred as it always was: scopes, "authenticated", "public".
    assert fns[("POST", "/upload")].role_required == "files:write"
    assert fns[("POST", "/orders")].role_required == "authenticated"
    assert fns[("GET", "/open")].role_required == "public"


# ── What a file is, by what it holds ─────────────────────────────────────────

YAML_SPEC = """openapi: 3.0.0
info:
  title: Shop
  version: "1"
paths:
  /orders:
    get:
      summary: list the orders
"""


def test_yaml_and_json_are_told_by_what_they_hold_not_by_the_file_s_name(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    # The form's default name is spec.md: YAML pasted under it was refused.
    r = client.post(
        f"/api/targets/{target.id}/specs/text", json={"filename": "spec.md", "content": YAML_SPEC}
    )
    assert r.status_code == 201, r.text
    assert r.json()["source_format"] == "openapi"
    assert [f["path"] for f in r.json()["functions"]] == ["/orders"]
    as_json = json.dumps({"swagger": "2.0", "paths": {"/a": {"get": {}}}})
    for name in ("spec.md", "notes.txt", "no-extension"):
        fmt, fns = detect_and_parse(name, "", as_json.encode())
        assert fmt.value == "openapi" and len(fns) == 1


def test_prose_that_quotes_a_yaml_description_stays_prose() -> None:
    text = "# Notes\n\nGET /health - is it up\n\n```yaml\nopenapi: 3.0.0\npaths: {}\n```\n"
    fmt, fns = detect_and_parse("notes.md", "", text.encode())
    assert fmt.value == "markdown" and [f.path for f in fns] == ["/health"]


# ── How much was kept ────────────────────────────────────────────────────────


def test_a_description_past_the_cap_says_how_many_were_kept_and_dropped(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    doc = {"openapi": "3.0.0", "paths": {f"/items/{i}": {"get": {}} for i in range(1200)}}
    r = client.post(
        f"/api/targets/{target.id}/specs/text",
        json={"filename": "big.json", "content": json.dumps(doc)},
    )
    assert r.status_code == 201, r.text
    spec = r.json()
    assert (spec["parsed_count"], spec["kept_count"], spec["dropped_count"]) == (1200, 1000, 200)
    assert spec["function_count"] == 1000
    (warning,) = spec["warnings"]
    assert (
        "1,200 functions" in warning
        and "1,000 were kept" in warning
        and "200 were dropped" in warning
    )
    # It is said again whenever the catalog is read, not only once.
    again = client.get(f"/api/specs/{spec['id']}").json()
    assert again["dropped_count"] == 200 and again["warnings"] == spec["warnings"]
    listed = client.get(f"/api/targets/{target.id}/specs").json()[0]
    assert listed["dropped_count"] == 200

    # Its twin: a description under the cap drops nothing and warns of nothing.
    small = client.post(
        f"/api/targets/{target.id}/specs/text",
        json={"filename": "small.md", "content": "GET /a\nGET /b\n"},
    ).json()
    assert (small["parsed_count"], small["kept_count"], small["dropped_count"]) == (2, 2, 0)
    assert small["warnings"] == []


def test_a_reader_that_stopped_at_its_own_cap_says_there_was_more() -> None:
    line = " ".join(f"GET /api/items/{i}" for i in range(MAX_PARSED_FUNCTIONS + 50))
    parsed = read("big.md", "", line.encode())
    assert len(parsed.functions) == MAX_PARSED_FUNCTIONS and parsed.more is True
    assert read("small.md", "", b"GET /a").more is False


def test_a_large_yaml_description_without_merge_keys_is_not_refused_for_them() -> None:
    """The limit on what merge keys copy counted every pair of every mapping,
    and refused a description of a few thousand functions that used none."""
    import yaml

    doc = {
        "openapi": "3.0.0",
        "paths": {f"/p{i}": {"get": {"summary": "s", "tags": ["t"]}} for i in range(4000)},
    }
    _fmt, fns = detect_and_parse("api.yaml", "", yaml.safe_dump(doc).encode())
    assert len(fns) == 4000


# ── How long reading may take ────────────────────────────────────────────────


def test_the_host_like_expression_never_sees_more_than_a_host_could_be() -> None:
    """Twenty thousand characters took 2.5 s; an upload may be 15 MB."""
    started = time.thread_time()
    path, _params_ = _postman_raw_url("a" * 2_000_000 + "/x")
    assert time.thread_time() - started < 1.0
    assert path.endswith("/x")
    # What it is for still works.
    assert _postman_raw_url("api.example.test/health")[0] == "/health"
    assert _postman_raw_url("localhost:3000/a")[0] == "/a"
    assert _postman_raw_url("users/list")[0] == "/users/list"


MB = 1024 * 1024
HOSTILE = {
    "words": b"GET " * (15 * MB // 4),
    "one function a line": b"GET /a/b?x=1&y=2 - text\n" * (15 * MB // 24),
    "a long address": b"GET /" + b"a" * (15 * MB),
    "placeholders": b"GET /" + b"<a>/:b/" * (15 * MB // 7),
    "rows": b"POST /a\n| Field | Type | Required |\n" + b"| a | string | yes |\n" * (15 * MB // 20),
    "code blocks": b"```\nGET /a\n```\n" * (15 * MB // 14),
    "headings": b"### GET /a/b\n#### Request\n" * (15 * MB // 26),
    "labels": b"GET /a\n" + b"Role:\n" * (15 * MB // 6),
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_no_description_of_upload_size_holds_a_reader_for_long(name: str) -> None:
    """Every input here is as large as an upload may be and written to cost a
    reader as much as it can. Each is read, or refused, in seconds of work —
    inside the limit that would end it.

    What is measured is the reader's own work (this thread's processor time),
    not the clock on the wall: on a machine that is doing other things the
    wall says how busy the machine is. The limit of the reading itself is set
    aside for the same reason — it is the wall's."""
    started = time.thread_time()
    with budget.limit(600), contextlib.suppress(SpecParseError):
        read("hostile.md", "text/plain", HOSTILE[name])
    assert time.thread_time() - started < budget.MAX_PARSE_SECONDS * 0.75


def test_a_hostile_postman_collection_and_a_huge_openapi_document_are_read_in_seconds() -> None:
    collection = {
        "info": {"name": "x"},
        "item": [
            {"name": "a", "request": {"method": "GET", "url": "a" * (10 * MB) + "/x"}},
            *(
                {"name": "b", "request": {"method": "GET", "url": "a" * 290 + f"/x{i}"}}
                for i in range(5000)
            ),
        ],
    }
    openapi = {"openapi": "3.0.0", "paths": {f"/p{i}": {"get": {}} for i in range(120_000)}}
    for doc in (collection, openapi):
        data = json.dumps(doc).encode()
        started = time.thread_time()
        with budget.limit(600):
            read("doc.json", "", data)
        assert time.thread_time() - started < budget.MAX_PARSE_SECONDS * 0.75


def test_reading_past_the_time_limit_ends_with_a_clear_refusal(
    client, make_user, login, make_target, monkeypatch
) -> None:
    text = "\n".join(f"GET /api/items/{i} - item {i}" for i in range(60_000))
    # Under no limit of its own a reader is not interrupted…
    assert len(parse_prose(text)) == MAX_PARSE_CAP
    # …under one it is ended between two of its steps, and says why.
    with budget.limit(0.0), pytest.raises(budget.TookTooLong) as refused:
        time.sleep(0.01)
        parse_prose(text)
    assert "took longer than" in str(refused.value)

    # And through the API that is a refusal a person can read, not a failure.
    monkeypatch.setattr(budget, "MAX_PARSE_SECONDS", 0.0)
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/specs/text", json={"filename": "slow.md", "content": text}
    )
    assert r.status_code == 422
    assert "took longer than 0 seconds to read" in r.json()["detail"]
    assert client.get(f"/api/targets/{target.id}/specs").json() == []


MAX_PARSE_CAP = MAX_PARSED_FUNCTIONS


def test_yaml_is_read_under_the_limit_too() -> None:
    import yaml

    doc = {"openapi": "3.0.0", "paths": {f"/p{i}": {"get": {"summary": "s"}} for i in range(3000)}}
    text = yaml.safe_dump(doc).encode()
    with budget.limit(0.0), pytest.raises(budget.TookTooLong) as refused:
        time.sleep(0.01)
        read("api.yaml", "", text)
    assert "faster as JSON" in str(refused.value)


def test_a_recording_s_paths_are_stored_relative_to_the_target_s_base_url() -> None:
    entries = [
        {"request": {"method": "GET", "url": f"https://api.example.test{path}", "headers": []}}
        for path in ("/shop/api/items/17", "/status")
    ]
    data = json.dumps({"log": {"entries": entries}}).encode()
    at_root = read("s.har", "", data, "api.example.test", where=TARGET)
    assert {f.path for f in at_root.functions} == {"/shop/api/items/{id}", "/status"}
    assert at_root.warnings == []
    # A target registered at /shop: what the browser asked under it is stored
    # without it (a scan joins the path to the base URL), and what it asked
    # elsewhere on the host is said.
    under = read("s.har", "", data, "api.example.test", where=Where("api.example.test", "/shop"))
    assert {f.path for f in under.functions} == {"/api/items/{id}", "/status"}
    assert "1 recorded function(s) are not under" in under.warnings[0]


def test_a_function_whose_security_is_optional_is_one_anybody_may_call() -> None:
    """OpenAPI 3.0.3, Operation Object: "To make security optional, an empty
    security requirement ({}) can be included in the array." crAPI's
    description gives its QR code such a list, and the function was read as
    one for signed-in users: answered without a token, it was reported."""
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "security": [{"bearerAuth": []}],
        "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": {
            "/qr": {"get": {"security": [{}]}},
            "/either": {"get": {"security": [{}, {"bearerAuth": []}]}},
            "/mine": {"get": {}},
            "/open": {"get": {"security": []}},
        },
    }
    fns = _fns(read("api.json", "", json.dumps(doc).encode()))
    assert fns[("GET", "/qr")].role_required == "public"
    assert fns[("GET", "/either")].role_required == "public"
    assert fns[("GET", "/mine")].role_required == "authenticated"
    assert fns[("GET", "/open")].role_required == "public"
