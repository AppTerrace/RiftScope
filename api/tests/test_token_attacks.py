"""The token attacks (app/scanning/token_attacks.py): a token the server did
not sign, sent to see whether it is taken — against an API that verifies its
tokens wrongly in one way at a time (tests/token_app.py), and one that does
it properly."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from cvss import CVSS3

from app.enums import Confidence, DestructiveClass, Severity, TargetAuthKind
from app.oast import store
from app.oast.session import OobSession
from app.scanning import api_attacks, attacks, token_attacks
from app.scanning.access_matrix import Account
from app.scanning.api_attacks import functions_of
from app.scanning.auth import AuthSession, AuthSpec
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient
from tests.token_app import KID, PUBLIC, Api, jwks, serving

ACCESS = DestructiveClass.API_ACCESS_CONTROL
FUNCTIONS = functions_of(
    [
        {"path": "/api/ping", "method": "GET"},
        {"path": "/api/me", "method": "GET"},
        {"path": "/api/notes", "method": "GET"},
        {"path": "/api/notes/{id}", "method": "GET"},
    ]
)


def _session(api: Api, token: str) -> AuthSession:
    spec = AuthSpec(
        kind=TargetAuthKind.HEADER,
        static_headers={"Authorization": f"Bearer {token}"},
        secrets=(token,),
    )
    return AuthSession(spec, api.url)


def _run(api: Api, *, further: bool = True, oob=None, functions=FUNCTIONS):
    """The scan runs as ana; ben is its further account."""
    now = datetime.now(UTC)
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=True,
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=8.0,
        auth=_session(api, api.token_for(1)),
    )
    accounts = [Account("primary", 10, client.auth, own=True, name="ana")]
    if further:
        ben = _session(api, api.token_for(2))
        client.sign_in(ben, "ben")
        accounts.append(Account("ben", 10, ben, name="ben"))
    found = list(token_attacks.check(client, api.url, functions, accounts, oob=oob))
    return found, attacks.notes_for(client, ACCESS), client


def _band(score: float) -> str:
    for name, top in (("info", 0.0), ("low", 3.9), ("medium", 6.9), ("high", 8.9)):
        if score <= top:
            return name
    return "critical"


def _consistent(findings) -> None:
    for f in findings:
        assert _band(float(CVSS3(f.cvss_vector).scores()[0])) == f.severity.value, f.title


def _nothing_of_a_token(api: Api, findings) -> None:
    """No token, and no part of one, is in what a finding says."""
    said = " ".join(f.title + f.description + f.evidence + f.remediation for f in findings)
    for token in api.tokens_seen:
        for part in token.split("."):
            assert len(part) < 12 or part not in said


def test_a_backend_that_verifies_its_tokens_is_sent_the_forgeries_and_reports_none() -> None:
    with serving() as api:
        found, notes, client = _run(api)
        assert found == []
        forged = {t for t in api.tokens_seen if not token_attacks.verifies(PUBLIC, t, "RS256")}
        # A random signature, four spellings of the public key, two kid paths
        # and a key of the scan's own: each was sent, and each refused.
        assert len(forged) >= 1 + token_attacks.MAX_KEY_SPELLINGS + len(token_attacks.KID_PATHS) + 1
        # Every request was a GET, and within what the plan counts.
        assert {m for m, _p in api.requests} == {"GET"}
        assert client.request_count <= token_attacks.REQUEST_BOUND
        # What needs a key the run never learned says so.
        assert any("learned no key" in n for n in notes)
        assert any("no callback listener" in n for n in notes)


@pytest.mark.parametrize("spelling", ["pem", "pem_stripped", "pkcs1", "der"])
def test_a_token_re_signed_with_the_public_key_is_found(spelling: str) -> None:
    with serving(Api(confused=spelling)) as api:
        found, _notes, _client = _run(api, further=False)
        confusion = [f for f in found if f.param == "alg"]
        [f] = confusion
        assert f.title == (
            "API accepts a token re-signed with its own public key (algorithm confusion)"
        )
        assert (f.cwe, f.severity, f.confidence) == ("CWE-347", Severity.CRITICAL, Confidence.HIGH)
        assert f.endpoint == "/api/me" and f.test_class == ACCESS.value
        assert "random bytes for a signature -> refused" in f.evidence
        assert f.proof
        _consistent(found)
        _nothing_of_a_token(api, found)
        # With a key it learned, the run also asked whether an expired token
        # is taken: this backend looks at exp.
        assert not [f for f in found if f.param == "exp"]


def test_keys_named_only_by_the_openid_configuration_are_found_too() -> None:
    with serving(Api(confused="pem", keys_at="/oauth/keys")) as api:
        found, _notes, _client = _run(api, further=False)
        assert [f.param for f in found] == ["alg"]
        asked = [p for _m, p in api.requests]
        assert "/.well-known/openid-configuration" in asked and "/oauth/keys" in asked


def test_without_published_keys_algorithm_confusion_is_not_guessed_at() -> None:
    with serving(Api(confused="pem", publishes=False)) as api:
        found, notes, _client = _run(api, further=False)
        assert found == []
        assert any("publishes no public key" in n for n in notes)


def test_the_published_key_is_the_one_the_token_is_signed_with() -> None:
    keys = jwks()["keys"]
    other, own = token_attacks.public_key(keys[0]), token_attacks.public_key(keys[1])
    token = Api().token_for(1)
    assert token_attacks.verifies(own, token, "RS256")
    assert not token_attacks.verifies(other, token, "RS256")
    assert own.public_numbers() == PUBLIC.public_numbers()
    assert token_attacks.public_key({"kty": "oct", "k": "AAAA"}) is None
    assert token_attacks.public_key("not a key") is None
    assert len(token_attacks.spellings(own)) == token_attacks.MAX_KEY_SPELLINGS


def test_a_key_read_from_the_path_a_token_names_is_found() -> None:
    with serving(Api(kid_is_a_path=True)) as api:
        found, _notes, _client = _run(api, further=False)
        [f] = [f for f in found if f.param == "kid"]
        assert f.title == "API reads a token's signing key from a path the token names (kid)"
        assert f.severity == Severity.CRITICAL and f.confidence == Confidence.HIGH
        assert "/dev/null" in f.evidence and "a kid that names no file -> refused" in f.evidence
        _consistent(found)
        _nothing_of_a_token(api, found)
        # Only a path to an empty file is written into kid: no quote, no query.
        for token in api.tokens_seen:
            header = json.loads(token_attacks._unb64(token.split(".")[0]))
            kid = str(header.get("kid", ""))
            assert kid == KID or kid.endswith("/dev/null") or kid.startswith("riftscope-")


def test_a_backend_whose_secret_is_empty_is_not_reported_as_a_kid_path() -> None:
    """A token signed with nothing is taken whatever its kid says: the key is
    empty, which the session check reads off the token."""
    with serving(Api(secret="")) as api:
        found, notes, _client = _run(api, further=False)
        assert not [f for f in found if f.param.startswith(("kid", "alg"))]
        assert any("the API's own tokens are signed so" in n for n in notes)


def test_a_backend_that_also_takes_an_empty_hmac_secret_is_found() -> None:
    """Its own tokens are RS256, and a token that names HS256 is verified
    with an empty secret: whatever the kid names, which no path explains."""
    with serving(Api(empty_hs256=True)) as api:
        found, _notes, _client = _run(api, further=False)
        [f] = [f for f in found if f.param == "alg (empty secret)"]
        assert f.title == "API accepts a token signed with an empty secret"
        assert (f.cwe, f.severity, f.confidence) == ("CWE-347", Severity.CRITICAL, Confidence.HIGH)
        assert "RS256" in f.description and "with one that names nothing" in f.evidence
        assert not [f for f in found if f.param == "kid"]
        _consistent(found)
        _nothing_of_a_token(api, found)


@pytest.mark.parametrize(
    ("unchecked", "field", "what"),
    [("HS256", "alg", "it names HS256"), ("jwk", "jwk", "it carries a key of its own (jwk)")],
)
def test_a_header_that_switches_the_signature_check_off_is_found_once(
    unchecked: str, field: str, what: str
) -> None:
    """The forgery is taken, and so is its control with random bytes for a
    signature: no key was needed, and that is what is filed — once, not as
    the attack that "held"."""
    with serving(Api(unchecked=unchecked)) as api:
        found, _notes, client = _run(api)
        [f] = [f for f in found if f.title.endswith("once its header is changed")]
        assert f.title == "API accepts a token with any signature once its header is changed"
        assert f.param == f"{field} (any signature)"
        assert (f.cwe, f.severity, f.confidence) == ("CWE-347", Severity.CRITICAL, Confidence.HIGH)
        assert what in f.description and what in f.evidence
        # Not reported as the attack whose control it is, nor as a kid read
        # from a path.
        assert not [g for g in found if g.param in ("alg", "kid", "jwk")]
        # It signs tokens the target takes: another account's data is reached.
        [claims] = [g for g in found if g.param == "claims"]
        assert "random bytes for a signature" in claims.description
        _consistent(found)
        _nothing_of_a_token(api, found)
        assert client.request_count <= token_attacks.REQUEST_BOUND


def test_a_key_the_token_carries_is_found() -> None:
    with serving(Api(trusts_jwk=True)) as api:
        found, _notes, _client = _run(api, further=False)
        [f] = [f for f in found if f.param == "jwk"]
        assert f.title == "API accepts a token signed with a key the token itself carries (jwk)"
        assert f.severity == Severity.CRITICAL and f.confidence == Confidence.HIGH
        _consistent(found)
        _nothing_of_a_token(api, found)


def test_a_backend_that_verifies_nothing_is_left_to_the_finding_that_says_so() -> None:
    """A random signature is taken: the class reports that already, and the
    finer attacks would each "hold" for no reason of their own."""
    with serving(Api(checks_signature=False)) as api:
        found, notes, _client = _run(api)
        assert found == []
        assert any("nothing verifies it" in n for n in notes)


def test_an_expired_token_that_is_taken_is_found_where_a_key_is_known() -> None:
    with serving(Api(secret="changeme", checks_expiry=False)) as api:
        found, _notes, _client = _run(api, further=False)
        [f] = [f for f in found if f.param == "exp"]
        assert f.title == "API accepts a token that says it has expired"
        assert (f.cwe, f.severity) == ("CWE-613", Severity.MEDIUM)
        assert "well-known secret" in f.evidence
        _consistent(found)
        _nothing_of_a_token(api, found)
    # The same backend, looking at exp: the expired token is refused.
    with serving(Api(secret="changeme")) as api:
        found, _notes, _client = _run(api, further=False)
        assert not [f for f in found if f.param == "exp"]
    # A backend whose tokens state no expiry: the session check says so, and
    # nothing is sent to say it again.
    with serving(Api(secret="changeme", checks_expiry=False, states_expiry=False)) as api:
        found, notes, _client = _run(api, further=False)
        assert not [f for f in found if f.param == "exp"]
        assert any("states no expiry" in n for n in notes)


def test_a_changed_account_claim_is_served_the_other_accounts_data() -> None:
    with serving(Api(trusts_jwk=True)) as api:
        found, _notes, _client = _run(api)
        [f] = [f for f in found if f.param == "claims"]
        assert f.title == "Token with a changed account claim is served another account's data"
        assert (f.severity, f.confidence) == (Severity.CRITICAL, Confidence.HIGH)
        assert f.endpoint == "/api/me"
        assert "sub" in f.evidence and "'ben'" in f.evidence
        # Names of fields, never what the other account's answer held.
        assert "ben@shop.example" not in f.evidence + f.description
        _consistent(found)
        _nothing_of_a_token(api, found)


def test_an_object_of_the_other_account_is_what_a_changed_claim_is_judged_by() -> None:
    """With no function that answers for the caller, an object under a
    function that names one is found as the access checks find it."""
    functions = [f for f in FUNCTIONS if f.path != "/api/me"]
    with serving(Api(secret="secret")) as api:
        found, _notes, _client = _run(api, functions=functions)
        [f] = [f for f in found if f.param == "claims"]
        assert f.endpoint in ("/api/notes", "/api/notes/{id}")


def test_a_changed_claim_the_backend_does_not_go_by_is_not_reported() -> None:
    """The run knows the key, and the claims it writes are not the one the
    backend reads the account from: the changed token is answered as the
    scan's own, and nothing is said of another account."""
    with serving(Api(secret="changeme", account_claim="acct")) as api:
        found, _notes, client = _run(api)
        assert found == []
        # The changed token was sent: ben's sub and name, ana's own account.
        said = [json.loads(token_attacks._unb64(t.split(".")[1])) for t in api.tokens_seen]
        assert any(c.get("sub") == "2" and c.get("acct") == "1" for c in said)
        assert client.request_count <= token_attacks.REQUEST_BOUND


def test_a_changed_claim_needs_a_further_account_and_a_key() -> None:
    with serving(Api(trusts_jwk=True)) as api:
        found, notes, _client = _run(api, further=False)
        assert not [f for f in found if f.param == "claims"]
        assert any("no further account" in n for n in notes)


def _listener(api: Api) -> OobSession:
    """A callback session that "hears" what the stand-in wrote down as fetched."""

    def read(wanted: list[str]) -> dict[str, list[store.Hit]]:
        return {
            token: [store.Hit(token, datetime.now(UTC), "127.0.0.1", "GET", f"/c/{token}", "x")]
            for token in wanted
            if any(token in url for url in api.fetched)
        }

    return OobSession("http://callback.test", read, lambda: True, grace=0.0)


def test_a_server_that_fetches_the_keys_a_token_names_is_a_lead() -> None:
    with serving(Api(fetches_keys=True)) as api:
        found, _notes, _client = _run(api, further=False, oob=_listener(api))
        [f] = found
        assert f.title == "API fetches a token's signing keys from an address the token names"
        # Heard, not shown to be taken: a lead, for a person.
        assert (f.severity, f.confidence) == (Severity.HIGH, Confidence.MEDIUM)
        assert "lead" in f.description and "jku" in f.evidence
        assert "callback.test" not in f.evidence
        _consistent(found)
    with serving() as api:
        found, _notes, _client = _run(api, further=False, oob=_listener(api))
        assert found == []


def test_a_focus_scan_with_both_keys_sends_the_token_attacks_and_says_so_first(
    client, make_user, login, make_project, db
) -> None:
    """The whole way: approved functions, a bearer token for the scan's own
    account and one for a further account, a plan that says what will be
    sent, and the findings of a backend that takes a key from the token."""
    from app.apk import endpoints as apk_endpoints
    from app.rbac import Role
    from tests.test_destructive import _destructive_target, _wait

    named = [
        {"path": "/api/me", "methods": ["GET"], "params": []},
        {"path": "/api/notes", "methods": ["GET"], "params": []},
        {"path": "/api/notes/{id}", "methods": ["GET"], "params": []},
    ]
    with serving(Api(trusts_jwk=True)) as api:
        target = _destructive_target(db, make_project, api.port, granted=True)
        login(make_user(Role.LEAD))
        r = client.post(
            f"/api/targets/{target.id}/specs/text",
            json={
                "filename": "notes-1.0-endpoints.openapi.json",
                "content": apk_endpoints.openapi_document("Notes", "1.0", named).decode(),
            },
        )
        assert r.status_code == 201, r.text
        spec = r.json()
        ids = [f["id"] for f in spec["functions"]]
        r = client.post(f"/api/specs/{spec['id']}/approve", json={"approved_function_ids": ids})
        assert r.status_code == 200, r.text
        own, other = api.token_for(1), api.token_for(2)
        bearer = {"kind": "header", "header_name": "Authorization"}
        r = client.put(f"/api/targets/{target.id}/auth", json={**bearer, "secret": f"Bearer {own}"})
        assert r.status_code == 200, r.text
        r = client.post(f"/api/targets/{target.id}/identities", json={"label": "ben", "rank": 10})
        assert r.status_code == 201, r.text
        r = client.put(
            f"/api/targets/{target.id}/identities/{r.json()['id']}",
            json={**bearer, "secret": f"Bearer {other}"},
        )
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
        notes = " ".join(scan["plan"]["notes"])
        # The plan says what the class does with the token, in capitals where
        # it reads something of another account.
        assert "with a kid that names an empty file" in notes
        assert "THE ANSWER MEANT FOR ANOTHER ACCOUNT IS THEN READ ONCE" in notes
        assert api.requests == []  # a plan sends nothing

        assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        done = _wait(client, scan["id"], seconds=180)
        assert done["status"] == "completed", done
        findings = client.get(f"/api/targets/{target.id}/findings").json()
        by_title = {f["title"]: f for f in findings}
        carried = by_title["API accepts a token signed with a key the token itself carries (jwk)"]
        assert carried["severity"] == "critical" and carried["endpoint"] == "/api/me"
        changed = by_title["Token with a changed account claim is served another account's data"]
        detail = client.get(f"/api/findings/{changed['id']}").json()
        assert detail["test_class"] == ACCESS.value
        # A backend that takes a key from the token is not said to be confused
        # about algorithms, nor to read keys from a path.
        assert not [t for t in by_title if "algorithm confusion" in t or "(kid)" in t]
        # No token — the scan's, the other account's or a forged one — is in
        # what was stored, and what was sent is within what the plan counted.
        stored = client.get(f"/api/targets/{target.id}/findings").text + str(detail)
        for token in {own, other, *api.tokens_seen}:
            assert token not in stored
            assert all(part not in stored for part in token.split(".") if len(part) > 20)
        assert done["requests_made"] <= scan["plan"]["estimated_requests"]
        assert {m for m, _p in api.requests} == {"GET"}


def test_a_session_that_is_no_token_is_sent_nothing() -> None:
    with serving() as api:
        now = datetime.now(UTC)
        client = ScopedHttpClient(
            EgressContext(
                allowed_hosts=frozenset({"127.0.0.1"}),
                window_start=now - timedelta(hours=1),
                window_end=now + timedelta(hours=1),
                allow_private_ips=True,
                allow_destructive=True,
            ),
            rate_limiter=RateLimiter(1000.0),
            timeout=8.0,
            auth=_session(api, "0123456789abcdef0123456789abcdef"),
        )
        assert list(token_attacks.check(client, api.url, FUNCTIONS, [])) == []
        assert api.requests == []


def test_the_class_counts_what_the_token_attacks_send() -> None:
    assert api_attacks.TOKEN_ATTACK_REQUESTS == token_attacks.REQUEST_BOUND
    assert api_attacks.RUN_BOUND[ACCESS] >= token_attacks.REQUEST_BOUND
    assert "ANOTHER ACCOUNT" in api_attacks.EFFECTS[ACCESS]
