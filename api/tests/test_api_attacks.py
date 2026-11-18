"""The destructive classes on the functions of an API — the backend of a
mobile app (``api_attack_target.py``): what each class finds in a function
with the weakness, what it concludes of the same function without it, what it
leaves alone, and what it is bounded by."""

from datetime import UTC, datetime, timedelta

import pytest

from app.enums import Confidence, DestructiveClass, Severity, TargetAuthKind
from app.scanning import api_attacks, attacks, destructive
from app.scanning.api_attacks import ApiFunction, functions_of
from app.scanning.auth import AuthSession, AuthSpec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from tests.api_attack_target import Api, scoped, serving, token_for

ACCESS = DestructiveClass.API_ACCESS_CONTROL


def _client(*, allow_destructive: bool = True, max_requests: int = 0) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=allow_destructive,
        ),
        rate_limiter=RateLimiter(1000.0),
        max_requests=max_requests,
        timeout=8.0,
    )


def _signed_in(api: Api, user_id: int = 1, **kwargs) -> ScopedHttpClient:
    client = _client(**kwargs)
    token = token_for(user_id)
    client.auth = AuthSession(
        AuthSpec(
            kind=TargetAuthKind.HEADER,
            static_headers={"Authorization": f"Bearer {token}"},
            secrets=(token,),
        ),
        api.url,
    )
    return client


def _run(test_class: DestructiveClass, client: ScopedHttpClient, api: Api, *paths: str):
    found = []
    for fn in functions_of(scoped(*paths)):
        found += list(destructive.run_api_check(test_class, client, api.url, fn))
    return found


@pytest.fixture
def quick_pauses(monkeypatch) -> None:
    monkeypatch.setattr(attacks, "DELAY_SECONDS", 1)


# ── Functions ────────────────────────────────────────────────────────────────


def test_a_plans_functions_are_one_per_method_with_their_query_parameters() -> None:
    fns = functions_of(
        [
            {
                "path": "users/{id}",
                "method": "GET",
                "methods": ["GET", "DELETE"],
                "params": [
                    {"name": "expand", "in": "query"},
                    {"name": "id", "in": "path"},
                    {"name": "body", "in": "body"},
                ],
                "role": "authenticated",
                "function_id": "f1",
            },
            {"path": "/legacy", "method": "POST"},  # a plan from before it carried more
            "not an entry",
        ]
    )
    assert [(f.method, f.path, f.query, f.role) for f in fns] == [
        ("GET", "/users/{id}", ("expand",), "authenticated"),
        ("DELETE", "/users/{id}", (), "authenticated"),
        ("POST", "/legacy", (), ""),
    ]
    assert fns[0].placeholders == ("id",)


def test_a_placeholder_is_filled_with_a_value_of_its_kind() -> None:
    fn = ApiFunction("GET", "/shops/{shopUuid}/items/{item_id}/{slug}", ("q", "page"))
    assert fn.url("http://api.test/v1/") == (
        "http://api.test/v1/shops/00000000-0000-4000-8000-000000000001/items/1/test?q=a&page=1"
    )
    # A value under attack is written into the path as one segment.
    assert fn.url("http://api.test", {"item_id": "1' AND/x", "?q": "a b"}).startswith(
        "http://api.test/shops/00000000-0000-4000-8000-000000000001/items/1%27%20AND%2Fx/test?q=a+b"
    )


def test_every_class_with_functions_to_attack_is_registered_and_bounded() -> None:
    assert set(destructive.API_CHECKS) >= set(api_attacks.RUN_BOUND)
    assert all(destructive.is_implemented(d) for d in DestructiveClass)
    # A class that works on functions alone is planned only where there are some.
    assert ACCESS not in destructive.planned(scoped=False)
    assert set(destructive.planned(scoped=True)) == set(DestructiveClass)
    assert destructive.request_bound(ACCESS) == 0
    assert destructive.request_bound(ACCESS, scoped=True) == api_attacks.RUN_BOUND[ACCESS]
    assert (
        destructive.request_bound(DestructiveClass.BRUTE_FORCE, scoped=True)
        == attacks.RUN_BOUND[DestructiveClass.BRUTE_FORCE]
        + api_attacks.RUN_BOUND[DestructiveClass.BRUTE_FORCE]
    )


def test_a_class_a_deployment_switched_off_sends_nothing_to_functions_either(monkeypatch) -> None:
    monkeypatch.setitem(
        destructive.DESTRUCTIVE_CHECKS, DestructiveClass.BRUTE_FORCE, destructive.not_implemented
    )
    with serving() as api:
        assert _run(DestructiveClass.BRUTE_FORCE, _client(), api, "/api/auth/login") == []
        assert api.requests == []
    assert destructive.request_bound(DestructiveClass.BRUTE_FORCE, scoped=True) == 0


def test_a_class_a_deployment_replaced_does_only_what_the_deployment_wrote(monkeypatch) -> None:
    """Its Rules of Engagement decided what that class does: the functions of
    an API are not attacked on top of it."""

    def own(client, base_url):
        yield from ()

    monkeypatch.setitem(destructive.DESTRUCTIVE_CHECKS, DestructiveClass.BRUTE_FORCE, own)
    with serving() as api:
        assert _run(DestructiveClass.BRUTE_FORCE, _client(), api, "/api/auth/login") == []
        assert api.requests == []
    assert destructive.request_bound(
        DestructiveClass.BRUTE_FORCE, scoped=True
    ) == destructive.request_bound(DestructiveClass.BRUTE_FORCE)


# ── Injection ────────────────────────────────────────────────────────────────


def test_sql_injection_is_found_in_a_placeholder_and_a_query_parameter() -> None:
    with serving() as api:
        found = _run(
            DestructiveClass.ACTIVE_SQL_INJECTION,
            _client(),
            api,
            "/api/items/{id}",
            "/api/safe-items/{id}",
            "/api/search",
            "/api/safe-search",
        )
    by_place = {(f.endpoint, f.param): f for f in found}
    assert set(by_place) == {("/api/items/{id}", "id"), ("/api/search", "q")}
    for f in by_place.values():
        assert f.title == f"SQL injection in parameter '{f.param}'"
        assert (f.severity, f.confidence, f.cwe) == (Severity.CRITICAL, Confidence.HIGH, "CWE-89")
        assert f.test_class == "active_sql_injection"
    # A condition that is false empties the answer: a 404 for one object, a
    # member of the list gone for a search.
    assert "HTTP 404" in by_place[("/api/items/{id}", "id")].evidence
    assert "gone" in by_place[("/api/search", "q")].evidence


def test_command_injection_is_found_in_a_placeholder(quick_pauses) -> None:
    with serving() as api:
        found = _run(
            DestructiveClass.COMMAND_INJECTION,
            _client(),
            api,
            "/api/ping/{host}",
            "/api/safe-ping/{host}",
        )
        assert [(f.endpoint, f.param, f.cwe) for f in found] == [
            ("/api/ping/{host}", "host", "CWE-78")
        ]
        assert found[0].confidence == Confidence.HIGH
        # Nothing but an echo and a sleep was handed to the shell.
        assert all("echo" in c or "sleep" in c or c == "1" for c in api.commands), api.commands


def test_functions_that_write_and_functions_named_for_what_they_do_are_left_alone() -> None:
    with serving() as api:
        client = _signed_in(api)
        for test_class in DestructiveClass:
            _run(
                test_class,
                client,
                api,
                "/api/users/{id}",
                "/api/orders",
                "/api/orders/{id}/cancel",
                "/api/auth/refresh",
            )
        assert api.written == 0 and api.cancelled == 0
        assert not [r for r in api.requests if r[0] != "GET"]
        said = destructive.notes(client, DestructiveClass.ACTIVE_SQL_INJECTION)
        # PUT and DELETE /api/users/{id}, POST /api/orders, POST /api/auth/refresh.
        assert "4 function(s) that write (POST, PUT, PATCH, DELETE) were not attacked" in said
        assert '/api/orders/{id}/cancel is named for what asking for it does ("cancel")' in said
        assert "4 function(s) that write" in destructive.notes(client, ACCESS)


def test_a_parameter_is_attacked_once_and_within_the_runs_allowance(monkeypatch) -> None:
    monkeypatch.setattr(attacks, "MAX_POINTS_PER_RUN", 1)
    with serving() as api:
        client = _client()
        sql = DestructiveClass.ACTIVE_SQL_INJECTION
        _run(sql, client, api, "/api/safe-items/{id}")
        sent = len(api.requests)
        assert 0 < sent <= attacks.SQL_REQUESTS_PER_POINT
        _run(sql, client, api, "/api/safe-items/{id}", "/api/safe-search")
        assert len(api.requests) == sent
        assert "more than the 1 this class attacks in one run" in destructive.notes(client, sql)


# ── Brute force ──────────────────────────────────────────────────────────────


def test_a_sign_in_function_with_a_default_password_is_found() -> None:
    with serving() as api:
        client = _signed_in(api)
        found = _run(DestructiveClass.BRUTE_FORCE, client, api)
        assert [f.title for f in found] == ["Login accepts default credentials (admin)"]
        f = found[0]
        assert (f.severity, f.confidence, f.cwe) == (Severity.CRITICAL, Confidence.HIGH, "CWE-1392")
        assert f.endpoint == "/api/auth/login"
        # It stopped at the pair that was accepted, and one wrong password after.
        users = [user for user, _password in api.logins if user in ("admin", "root")]
        assert users == ["admin", "admin", "admin"]
        # Every attempt was made as someone who is not signed in…
        assert api.tokens_seen == []
        # …and the function that only renews a session was not sent anything.
        assert api.written == 0
        # A sign-in that reads other names says nothing of its passwords.
        said = destructive.notes(client, DestructiveClass.BRUTE_FORCE)
        assert "/api/v2/login answered every attempt with HTTP 422" in said


def test_a_sign_in_function_that_never_refuses_is_reported_as_unlimited() -> None:
    with serving(Api(password="Zx9!long-and-not-on-any-list")) as api:
        found = _run(DestructiveClass.BRUTE_FORCE, _client(), api, "/api/auth/login")
        assert [(f.title, f.cwe, f.confidence) for f in found] == [
            ("Login does not limit repeated failed attempts", "CWE-307", Confidence.LOW)
        ]
        assert len(api.logins) == len(attacks.DEFAULT_CREDENTIALS) + 2
        assert len(api.logins) <= api_attacks.API_LOGIN_REQUESTS


def test_a_sign_in_function_that_begins_to_refuse_is_left_at_that() -> None:
    with serving(Api(password="Zx9!long-and-not-on-any-list", lock_after=4)) as api:
        client = _client()
        assert _run(DestructiveClass.BRUTE_FORCE, client, api, "/api/auth/login") == []
        assert len(api.logins) == 5
        assert "began to refuse after 4 attempt(s) (HTTP 429)" in destructive.notes(
            client, DestructiveClass.BRUTE_FORCE
        )


# ── API access control ───────────────────────────────────────────────────────


def test_objects_served_to_any_account_by_number_are_found_and_owned_ones_are_not() -> None:
    with serving() as api:
        found = _run(
            ACCESS,
            _signed_in(api),
            api,
            "/api/users/{id}",
            "/api/safe-users/{id}",
            "/api/products/{id}",
            "/api/me",
        )
    assert [(f.endpoint, f.param, f.cwe) for f in found] == [("/api/users/{id}", "id", "CWE-639")]
    f = found[0]
    assert f.title == "Objects of other accounts are served by number ('id')"
    # The objects say whose they are, and they are not all the caller's.
    assert (f.severity, f.confidence) == (Severity.HIGH, Confidence.HIGH)
    assert "email" in f.evidence and "user_id" in f.evidence
    # Field names, never what was in them.
    for person in ("ada@example.test", "ben@example.test", "5550102", "Ben"):
        assert person not in f.evidence and person not in f.description


def test_a_function_that_never_looks_at_the_session_is_found() -> None:
    with serving() as api:
        found = _run(ACCESS, _signed_in(api), api, "/api/profile", "/api/me", "/api/config")
    assert [(f.title, f.endpoint) for f in found] == [
        ("API function answers without authentication", "/api/profile")
    ]
    f = found[0]
    assert (f.severity, f.confidence, f.cwe) == (Severity.HIGH, Confidence.MEDIUM, "CWE-306")
    assert "without it -> HTTP 200 and the same answer" in f.evidence
    assert "ada@example.test" not in f.evidence


def test_what_the_specification_guards_and_serves_to_anyone_is_found_without_a_session() -> None:
    """A scan with no session is the anonymous asker. A function the
    specification says is for signed-in callers and that answers it anyway is
    open; one the specification says nothing of is reported for what it holds."""
    guarded = ApiFunction("GET", "/api/config", role="authenticated")
    with serving() as api:
        client = _client()
        found = list(destructive.run_api_check(ACCESS, client, api.url, guarded))
        assert [(f.cwe, f.confidence) for f in found] == [("CWE-306", Confidence.HIGH)]
        assert "Its specification says it is for: authenticated" in found[0].description
        assert _run(ACCESS, client, api, "/api/me", "/api/users/{id}") == []
        public = ApiFunction("GET", "/api/config", role="public")
        assert list(destructive.run_api_check(ACCESS, _client(), api.url, public)) == []


@pytest.mark.parametrize(
    ("behaviour", "title"),
    [
        ({"checks_signature": False}, "API accepts a session token with a forged signature"),
        ({"takes_unsigned": True}, "API accepts a session token that declares itself unsigned"),
    ],
)
def test_a_token_nobody_vouches_for_is_found_when_it_is_accepted(behaviour, title) -> None:
    with serving(Api(**behaviour)) as api:
        client = _signed_in(api, user_id=2)
        found = _run(ACCESS, client, api, "/api/me", "/api/safe-users/{id}")
        forged = [f for f in found if f.cwe == "CWE-347"]
        assert [(f.title, f.endpoint, f.param) for f in forged] == [
            (title, "/api/me", "Authorization")
        ]
        assert (forged[0].severity, forged[0].confidence) == (Severity.CRITICAL, Confidence.HIGH)
        # The forged token says what the scan's own says and no more…
        own = token_for(2)
        others = [t for t in api.tokens_seen if t != own]
        assert others and all(t.split(".")[1] == own.split(".")[1] for t in others)
        # …it is tried on one function of the run, and it is not in the finding.
        assert len(others) <= api_attacks.FORGED_TOKENS
        assert own.split(".")[1] not in forged[0].evidence + forged[0].description


def test_a_backend_that_checks_its_tokens_is_sent_two_forgeries_and_reports_none() -> None:
    with serving() as api:
        own = token_for(1)
        found = _run(ACCESS, _signed_in(api), api, "/api/me", "/api/safe-users/{id}")
        assert found == []
        assert len({t for t in api.tokens_seen if t != own}) == api_attacks.FORGED_TOKENS


def test_the_access_class_is_bounded_and_only_reads() -> None:
    with serving() as api:
        client = _signed_in(api)
        _run(ACCESS, client, api)
        reads = [p for _m, p in api.requests]
        assert all(m == "GET" for m, _p in api.requests)
        gets = sum(1 for f in functions_of(scoped()) if f.method == "GET")
        assert (
            len(reads)
            <= gets * api_attacks.ACCESS_REQUESTS_PER_FUNCTION + api_attacks.FORGED_TOKENS
        )
        assert len(reads) <= api_attacks.RUN_BOUND[ACCESS]
        assert api.cancelled == 0 and api.written == 0


def test_without_the_authorization_no_function_is_sent_a_state_changing_request() -> None:
    with serving() as api:
        client = _client(allow_destructive=False)
        for test_class in DestructiveClass:
            _run(test_class, client, api)
        assert not [r for r in api.requests if r[0] != "GET"]
        assert api.logins == []


# ── A scan: from the paths an app names to the attack on its backend ─────────


def test_a_focus_scan_with_both_keys_attacks_the_functions_an_app_names(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    """The whole way: the paths an analysed app names become an OpenAPI
    document (``apk/endpoints.py``), a person approves them in the catalog of
    the app's backend, and a Focus scan with both keys attacks them — the
    plan says so first, and each finding traces to its function."""
    from app.apk import endpoints as apk_endpoints
    from app.rbac import Role
    from tests.test_destructive import _destructive_target, _wait

    monkeypatch.setattr(attacks, "DELAY_SECONDS", 1)
    named = [
        {"path": "/api/items/{id}", "methods": ["GET"], "params": []},
        {"path": "/api/search", "methods": ["GET"], "params": ["q"]},
        {"path": "/api/users/{id}", "methods": ["GET", "DELETE"], "params": []},
        {"path": "/api/profile", "methods": [], "params": []},
        {"path": "/api/me", "methods": ["GET"], "params": []},
        {"path": "/api/orders", "methods": ["POST"], "params": []},
        {"path": "/api/auth/login", "methods": ["POST"], "params": []},
    ]
    with serving() as api:
        target = _destructive_target(db, make_project, api.port, granted=True)
        login(make_user(Role.LEAD))
        r = client.post(
            f"/api/targets/{target.id}/specs/text",
            json={
                "filename": "com.example.shop-4.2-endpoints.openapi.json",
                "content": apk_endpoints.openapi_document("Shop", "4.2", named).decode(),
            },
        )
        assert r.status_code == 201, r.text
        spec = r.json()
        ids = [f["id"] for f in spec["functions"]]
        r = client.post(f"/api/specs/{spec['id']}/approve", json={"approved_function_ids": ids})
        assert r.status_code == 200, r.text
        r = client.put(
            f"/api/targets/{target.id}/auth",
            json={
                "kind": "header",
                "header_name": "Authorization",
                "secret": f"Bearer {token_for(1)}",
            },
        )
        assert r.status_code == 200, r.text

        body = {
            "profile": "focus",
            "intensity": "active",
            "destructive": True,
            "function_ids": ids,
            "rate_per_second": 50,
        }
        r = client.post(f"/api/targets/{target.id}/scans", json=body)
        assert r.status_code == 201, r.text
        scan = r.json()
        # A scan scoped to functions plans the class that works on them…
        assert set(scan["plan"]["destructive_classes"]) == {d.value for d in DestructiveClass}
        by_path = {e["path"]: e for e in scan["plan"]["scoped_endpoints"]}
        assert by_path["/api/users/{id}"]["methods"] == ["GET", "DELETE"]
        assert by_path["/api/search"]["params"] == [{"name": "q", "in": "query"}]
        notes = [n for n in scan["plan"]["notes"] if n.startswith("Destructive:")]
        assert notes[0].startswith("Destructive: 5 authorized attack class(es) — ")
        # …tells its reviewer what that class does…
        assert (
            "api access control: each function that is read is asked for up to 4 times"
            in (notes[1])
        )
        assert "a finding names its fields only" in notes[1]
        # …and how the functions are attacked: 8 of them, the 5 that are read.
        assert (
            "the 8 approved function(s) are attacked as an API's — the 5 that are read"
            in (notes[2])
        )
        # …and counts it: what a scan of pages sends, and what functions add.
        unscoped = client.post(
            f"/api/targets/{target.id}/scans",
            json={"profile": "full", "intensity": "active", "destructive": True},
        ).json()
        assert ACCESS.value not in unscoped["plan"]["destructive_classes"]
        assert sum(destructive.request_bound(d, scoped=True) for d in DestructiveClass) == sum(
            attacks.RUN_BOUND.values()
        ) + sum(api_attacks.RUN_BOUND.values())

        assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        s = _wait(client, scan["id"], seconds=180)
        assert s["status"] == "completed", s
        stages = {st["key"]: st for st in s["timeline"]}
        assert stages[ACCESS.value]["state"] == "done" and stages[ACCESS.value]["requests"] > 0
        assert "3 function(s) that write" in stages[ACCESS.value]["detail"]

        findings = client.get(f"/api/targets/{target.id}/findings").json()
        found = {(f["title"], f["endpoint"]) for f in findings}
        assert found >= {
            ("SQL injection in parameter 'id'", "/api/items/{id}"),
            ("SQL injection in parameter 'q'", "/api/search"),
            ("Objects of other accounts are served by number ('id')", "/api/users/{id}"),
            ("API function answers without authentication", "/api/profile"),
            ("Login accepts default credentials (admin)", "/api/auth/login"),
        }
        # Each traces to the function it was found in.
        users = next(f for f in spec["functions"] if f["path"] == "/api/users/{id}")
        served = next(f for f in findings if f["cwe"] == "CWE-639")
        detail = client.get(f"/api/findings/{served['id']}").json()
        assert detail["catalog_function_id"] in {
            f["id"] for f in spec["functions"] if f["path"] == users["path"]
        }
        assert detail["test_class"] == ACCESS.value
        # The scan's token is in no finding, and nothing was written or deleted.
        assert token_for(1) not in client.get(f"/api/targets/{target.id}/findings").text
        assert api.written == 0
        assert not [r for r in api.requests if r[0] in ("PUT", "PATCH", "DELETE")]
