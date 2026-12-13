"""The destructive classes on the functions of an API — the backend of a
mobile app (``api_attack_target.py``): what each class finds in a function
with the weakness, what it concludes of the same function without it, what it
leaves alone, and what it is bounded by."""

import re
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import pytest

from app.enums import Confidence, DestructiveClass, Severity, TargetAuthKind
from app.scanning import api_attacks, attacks, destructive
from app.scanning.api_attacks import ApiFunction, functions_of
from app.scanning.auth import AuthSession, AuthSpec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from tests.api_attack_target import Api, scoped, serving, token_for
from tests.stored_diagnostics import stored_diagnostics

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
    # …and the one that runs a flow, only in a scan that was asked for one.
    assert set(destructive.planned(scoped=True)) == set(DestructiveClass) - destructive.FLOW_ONLY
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
        assert not [r for r in api.requests if r[0] not in ("GET", "OPTIONS")]
        said = destructive.notes(client, DestructiveClass.ACTIVE_SQL_INJECTION)
        # PUT and DELETE /api/users/{id}, POST /api/orders, POST /api/auth/refresh.
        assert "4 function(s) that write were not attacked" in said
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
        # The password that worked is not written down: the entry of the list is.
        entry = re.search(r"the password \*{8} \(entry (\d+) of the ", f.evidence)
        assert entry is not None
        user, password = attacks.DEFAULT_CREDENTIALS[int(entry.group(1)) - 1]
        assert user == "admin" and password not in f.evidence.replace(f"user name {user!r}", "")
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
    assert (f.severity, f.confidence) == (Severity.MEDIUM, Confidence.HIGH)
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
    """…but for an object whose address says it takes a write: that one is
    sent back as it was read (the test below). Nothing else is written, and
    no address is written to on a guess."""
    with serving() as api:
        client = _signed_in(api)
        _run(ACCESS, client, api)
        reads = [p for _m, p in api.requests]
        written = [p for m, p in api.requests if m == "POST"]  # the stand-in's name for a write
        assert {urlsplit(p).path for p in written} <= {
            "/api/catalog/1",
            "/api/safe-catalog/1",
            "/api/echo-catalog/1",
        }
        assert {m for m, _p in api.requests} <= {"GET", "OPTIONS", "POST"}
        gets = sum(1 for f in functions_of(scoped()) if f.method == "GET")
        assert len(reads) <= (
            gets * api_attacks.ACCESS_REQUESTS_PER_FUNCTION
            + api_attacks.FORGED_TOKENS
            + api_attacks.MAX_ANONYMOUS_WRITES * api_attacks.ANONYMOUS_WRITE_REQUESTS
        )
        assert len(reads) <= api_attacks.RUN_BOUND[ACCESS]
        assert api.cancelled == 0 and api.written == 0


def test_an_object_anyone_may_write_to_is_found_and_left_as_it_was() -> None:
    """A resource's write methods are made by the framework along with its
    read, and nobody guarded them: PUT with no session is answered as done.
    The scan asks only where the address itself says it takes a write, sends
    the object back as it was read, proves the write with a marker in one
    text, and puts back what the object held."""
    with serving() as api:
        before = dict(api.catalog[1])
        found = _run(ACCESS, _signed_in(api), api, "/api/catalog/{id}", "/api/safe-catalog/{id}")
        assert [(f.title, f.endpoint, f.cwe) for f in found] == [
            (
                "API function takes a write from someone who is not signed in",
                "/api/catalog/{id}",
                "CWE-306",
            )
        ]
        f = found[0]
        assert (f.severity, f.confidence) == (Severity.HIGH, Confidence.HIGH)
        assert "a marker added to 'title'" in f.evidence
        assert "sent back what it held, and holds it again" in f.evidence
        # Field names, never what was in them.
        assert "Kettle" not in f.evidence and "Boils water" not in f.evidence
        # Three writes, none of them signed in: as read, with the marker, as read.
        open_writes = [w for w in api.catalog_writes if w[0] == "catalog"]
        assert [signed for _a, signed, _d in open_writes] == [False, False, False]
        first, marked, back = (doc for _a, _s, doc in open_writes)
        assert first == back == {"title": "Kettle", "description": "Boils water", "price": 30}
        assert marked["title"].startswith("Kettle rs-") and marked["price"] == 30
        # What the server sets is not sent, and the object is as it was.
        assert "id" not in first and "createdAt" not in first
        assert api.catalog[1] == before
        # The twin refused the first write: nothing more was sent to it.
        assert [w for w in api.catalog_writes if w[0] == "safe-catalog"] == []


def test_a_write_that_is_answered_and_not_applied_is_not_reported() -> None:
    """DVWA's demonstration API answers a PUT from anyone with what it was
    sent and keeps nothing of it. "Answered as done" was filed as a lead for
    a person to confirm, when the object read again had already said: the
    marker was not there."""
    with serving() as api:
        client = _signed_in(api)
        assert _run(ACCESS, client, api, "/api/echo-catalog/{id}") == []
        # Sent as read, then with the marker; nothing to put back.
        assert len([w for w in api.catalog_writes if w[0] == "echo-catalog"]) == 2
        assert "not shown to be applied, and not reported" in destructive.notes(client, ACCESS)


def test_an_address_that_does_not_say_it_takes_a_write_is_not_written_to() -> None:
    with serving() as api:
        _run(ACCESS, _signed_in(api), api, "/api/products/{id}", "/api/users/{id}")
        assert {m for m, _p in api.requests} == {"GET", "OPTIONS"}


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
        assert set(scan["plan"]["destructive_classes"]) == {
            d.value for d in DestructiveClass if d not in destructive.FLOW_ONLY
        }
        by_path = {e["path"]: e for e in scan["plan"]["scoped_endpoints"]}
        assert by_path["/api/users/{id}"]["methods"] == ["GET", "DELETE"]
        assert by_path["/api/search"]["params"] == [{"name": "q", "in": "query"}]
        notes = [n for n in scan["plan"]["notes"] if n.startswith("Destructive:")]
        assert notes[0].startswith("Destructive: 6 authorized attack class(es) — ")
        # …tells its reviewer what that class does…
        assert (
            "api access control: each function that is read is asked for up to 4 times"
            in (notes[1])
        )
        assert "a finding names its fields only" in notes[1]
        # …and how the functions are attacked: 8 of them, the 5 that are read.
        assert (
            "the 8 approved function(s) are attacked as an API — the 5 GET functions" in (notes[2])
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
        stages = {st["key"]: st for st in stored_diagnostics(db, s).timeline}
        assert stages[ACCESS.value]["state"] == "done" and stages[ACCESS.value]["requests"] > 0
        assert "3 function(s) that write" in stages[ACCESS.value]["detail"]
        # Which parts of the class sent what they ask, for the coverage catalog:
        # the functions asked with the session and without it, the numbers
        # beside the scan's own object; no registration function here, and no
        # account ranked below another to send a higher one's functions as.
        parts = s["engines"][ACCESS.value]["subtests"]
        assert parts["unauthenticated"] == "ran" and parts["object_numbers"] == "ran"
        assert parts["registration"].startswith("not_run")
        assert parts["function_writes"].startswith("not_run")
        assert set(parts) == {
            "unauthenticated",
            "object_numbers",
            "forged_token",
            "object_writes",
            "properties",
            "registration",
            "function_writes",
        }
        # The default sign-ins were sent to the function that signs in.
        assert s["engines"]["brute_force"]["subtests"]["default_passwords"] == "ran"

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


# ── Functions that write ─────────────────────────────────────────────────────

VALIDATION = DestructiveClass.API_INPUT_VALIDATION


def test_a_function_that_writes_is_asked_to_keep_the_rules_its_specification_states() -> None:
    with serving() as api:
        client = _client()
        found = _run(VALIDATION, client, api, "/api/bookings", "/api/safe-bookings")
        by_field = {(f.endpoint, f.param): f for f in found}
        # The number of seats: 1 to 8 by the specification, anything by the server.
        seats = by_field[("/api/bookings", "seats")]
        assert seats.title == (
            "API function accepts values its specification forbids in field 'seats'"
        )
        assert seats.cwe == "CWE-1284" and seats.severity == Severity.MEDIUM
        assert "its minimum is 1" in seats.description and "its maximum is 8" in seats.description
        assert "- below_min: sent 0 -> HTTP 201" in seats.evidence
        assert "- wrong_type: sent abc -> HTTP 201" in seats.evidence
        # A note past its length is taken as well; a format rule, and rated as one.
        note = by_field[("/api/bookings", "note")]
        assert note.cwe == "CWE-1284" and note.severity == Severity.LOW
        # What the server checks produces nothing: the name, the size — and
        # nothing at all on the function that keeps every rule.
        assert ("/api/bookings", "guest") not in by_field
        assert ("/api/bookings", "size") not in by_field
        assert not [key for key in by_field if key[0] == "/api/safe-bookings"]

        # What was sent: a valid body first, then one rule broken at a time.
        sent = api.bodies["/api/bookings"]
        first = sent[0]
        assert 2 <= len(first["guest"]) <= 40 and 1 <= first["seats"] <= 8
        assert "guest" not in sent[1]  # required, left out
        assert all(1 <= len(doc) <= 4 for doc in sent)
        assert len(sent) <= 1 + api_attacks.MAX_WRITE_TESTS
        assert [doc["seats"] for doc in sent if doc.get("seats") in (0, 9)] == [0, 9]
        asked = destructive.asked(client, VALIDATION)
        assert asked["/api/bookings"] == ["guest", "note", "seats", "size"]
        # Written to, and nothing to read what was there: said.
        assert "what the tests wrote stays" in destructive.notes(client, VALIDATION)


def test_what_a_function_can_be_read_for_is_put_back() -> None:
    with serving() as api:
        client = _client()
        found = _run(VALIDATION, client, api, "/api/settings")
        [age] = found
        assert (age.endpoint, age.param, age.cwe) == ("/api/settings", "age", "CWE-1284")
        sent = api.bodies["/api/settings"]
        # The valid body is what the path showed: it changed nothing.
        assert sent[0] == {"display": "Ada", "age": 33}
        # …and after the tests the same body went once more.
        assert sent[-1] == {"display": "Ada", "age": 33} and len(sent) >= 3
        assert api.settings == {"display": "Ada", "age": 33}
        assert "was sent back what its path first showed" in destructive.notes(client, VALIDATION)


def test_functions_whose_writing_is_not_the_scans_to_do_are_left_alone() -> None:
    with serving() as api:
        client = _signed_in(api)
        for test_class in DestructiveClass:
            _run(
                test_class,
                client,
                api,
                "/api/accounts",  # takes a password, and the scan signs in
                "/api/users/{id}/name",  # names an object: whose?
                "/api/orders",  # a body the specification does not state
                "/api/users/{id}",  # …and a DELETE
            )
        assert api.written == 0 and api.bodies == {}
        assert not [r for r in api.requests if r[0] not in ("GET", "OPTIONS")]
        assert "function(s) that write were not attacked" in destructive.notes(client, VALIDATION)
        # Without a session a made-up password is nobody's: the function is sent.
        anonymous = _client()
        _run(VALIDATION, anonymous, api, "/api/accounts")
        assert [r for r in api.requests if r == ("POST", "/api/accounts")]


def test_the_injection_classes_write_into_the_text_fields_of_a_body() -> None:
    with serving() as api:
        client = _client()
        found = _run(DestructiveClass.ACTIVE_SQL_INJECTION, client, api, "/api/bookings")
        [finding] = found
        assert (finding.endpoint, finding.param, finding.cwe) == ("/api/bookings", "note", "CWE-89")
        assert "POST /api/bookings" in finding.evidence
        # Free text only: not the size (a choice), not the seats (a number).
        asked = destructive.asked(client, DestructiveClass.ACTIVE_SQL_INJECTION)
        assert asked["/api/bookings"] == ["guest", "note"]
        # The sound twin takes the same values and shows nothing.
        assert _run(DestructiveClass.ACTIVE_SQL_INJECTION, client, api, "/api/safe-bookings") == []


def test_without_the_authorization_no_body_is_sent() -> None:
    with serving() as api:
        client = _client(allow_destructive=False)
        assert _run(VALIDATION, client, api, "/api/bookings", "/api/settings") == []
        assert api.bodies == {} and not [r for r in api.requests if r[0] != "GET"]


def test_a_plans_body_fields_are_read_again_and_only_in_the_shapes_used() -> None:
    [fn] = functions_of(
        [
            {
                "path": "/api/bookings",
                "methods": ["POST"],
                "bodies": {
                    "POST": [
                        {"name": "seats", "in": "body", "type": "integer", "min": 1, "max": "8"},
                        {"name": "note", "in": "body", "type": "text"},  # no such type
                        {"name": "tag", "in": "form", "type": "string"},  # another encoding
                        {"name": "token", "in": "body", "type": "string", "example": "abc"},
                        "nonsense",
                    ]
                },
            }
        ]
    )
    assert [f.name for f in fn.body] == ["seats", "token"]
    assert fn.body[0].min == 1 and fn.body[0].max is None
    assert fn.body[1].secret is True


def test_a_specification_a_scan_is_served_becomes_functions_a_scan_then_tests(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    """The whole way: a scan is served the backend's own description of
    itself and keeps it; a person sends it to the Function Catalog with one
    request — nothing is asked of the target for it again — and approves its
    functions; a Focus scan with both keys then asks the functions that write
    to keep the rules that description states."""
    from app.models import Scan
    from app.rbac import Role
    from tests.test_destructive import _destructive_target, _wait

    monkeypatch.setattr(attacks, "DELAY_SECONDS", 1)
    with serving() as api:
        target = _destructive_target(db, make_project, api.port, granted=True)
        login(make_user(Role.LEAD))
        r = client.post(
            f"/api/targets/{target.id}/scans",
            json={"checks": ["api_exposure"], "rate_per_second": 50},
        )
        assert r.status_code == 201, r.text
        first = r.json()
        assert client.post(f"/api/scans/{first['id']}/approve", json={}).status_code == 200
        done = _wait(client, first["id"], seconds=120)
        assert done["status"] == "completed", done
        assert done["engines"]["api_exposure"]["spec"] == "/openapi.json"
        db.expire_all()
        kept = db.get(Scan, first["id"]).found_spec
        assert kept["path"] == "/openapi.json" and '"openapi"' in kept["text"]

        asked_before = len(api.requests)
        r = client.post(f"/api/scans/{first['id']}/found-spec/import")
        assert r.status_code == 201, r.text
        spec = r.json()
        assert len(api.requests) == asked_before  # read from what the scan kept
        assert spec["source_format"] == "openapi" and spec["filename"] == "openapi.json"
        by = {(f["method"], f["path"]): f for f in spec["functions"]}
        seats = next(p for p in by[("POST", "/api/bookings")]["params"] if p["name"] == "seats")
        assert seats == {
            "name": "seats", "in": "body", "required": True, "type": "integer", "min": 1, "max": 8
        }  # fmt: skip
        assert all(f["status"] == "pending" for f in spec["functions"])
        # A scan that was served none has none to send.
        other = client.post(
            f"/api/targets/{target.id}/scans", json={"checks": ["security_headers"]}
        ).json()
        r = client.post(f"/api/scans/{other['id']}/found-spec/import")
        assert r.status_code == 409

        ids = [f["id"] for f in spec["functions"]]
        r = client.post(f"/api/specs/{spec['id']}/approve", json={"approved_function_ids": ids})
        assert r.status_code == 200, r.text
        r = client.post(
            f"/api/targets/{target.id}/scans",
            json={
                "profile": "focus",
                "intensity": "active",
                "destructive": True,
                "function_ids": ids,
                "rate_per_second": 50,
            },
        )
        assert r.status_code == 201, r.text
        scan = r.json()
        assert VALIDATION.value in scan["plan"]["destructive_classes"]
        by_path = {e["path"]: e for e in scan["plan"]["scoped_endpoints"]}
        assert [f["name"] for f in by_path["/api/bookings"]["bodies"]["POST"]] == [
            "guest",
            "seats",
            "size",
            "note",
        ]
        notes = " ".join(n for n in scan["plan"]["notes"] if n.startswith("Destructive:"))
        assert "api input validation: each function that writes" in notes
        assert "The 3 writing functions (POST, PUT, PATCH) with a stated body" in notes
        assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        s = _wait(client, scan["id"], seconds=240)
        assert s["status"] == "completed", s
        stages = {st["key"]: st for st in stored_diagnostics(db, s).timeline}
        assert stages[VALIDATION.value]["state"] == "done"
        assert (
            "/api/settings was sent back what its path first showed"
            in (stages[VALIDATION.value]["detail"])
        )
        findings = client.get(f"/api/targets/{target.id}/findings").json()
        found = {(f["title"], f["endpoint"]) for f in findings}
        accepts = "API function accepts values its specification forbids in field"
        assert (f"{accepts} 'seats'", "/api/bookings") in found
        assert (f"{accepts} 'age'", "/api/settings") in found
        assert not any(e == "/api/safe-bookings" for _t, e in found)
        # The note pasted into SQL is found by the class that writes into it.
        assert ("SQL injection in parameter 'note'", "/api/bookings") in found or any(
            t.startswith("Parameter 'note' causes a database error") for t, _e in found
        )
        assert api.settings == {"display": "Ada", "age": 33}
        seats_finding = next(f for f in findings if f["title"] == f"{accepts} 'seats'")
        detail = client.get(f"/api/findings/{seats_finding['id']}").json()
        assert detail["catalog_function_id"] == by[("POST", "/api/bookings")]["id"]
        assert detail["test_class"] == VALIDATION.value
