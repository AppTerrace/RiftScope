"""Remediation advice: tailored to what a finding actually is, not to its CWE."""

import re

import pytest

from app.enums import ResolutionStack
from app.rbac import Role
from app.reporting import remediation_snippets as snippets
from app.reporting.mitigation import mitigation_for
from app.reporting.remediation_text import STRINGS
from app.resolutions_seed import _GUIDES

STACKS = [s.value for s in ResolutionStack]


def _finding(title: str, **over) -> dict:
    base = {
        "title": title,
        "description": "",
        "severity": "medium",
        "cwe": "CWE-0",
        "cve": "",
        "param": "",
        "endpoint": "/",
        "evidence": "",
        "remediation": "",
        "references": [],
        "test_class": "",
        "base_url": "https://shop.example.test",
        "target_hostname": "shop.example.test",
    }
    return {**base, **over}


# One finding of every kind the built-in checks report, as they title it.
BUILT_IN = [
    _finding(
        "Missing security header: content-security-policy",
        param="content-security-policy",
        cwe="CWE-1021",
        test_class="security_headers",
    ),
    _finding(
        "Weak security header: strict-transport-security",
        param="strict-transport-security (weak value)",
        description="The strict-transport-security header is set, but max-age=60 is short.",
        cwe="CWE-319",
        test_class="security_headers",
    ),
    _finding(
        "Version disclosure in server header",
        param="server",
        cwe="CWE-200",
        test_class="banner_disclosure",
    ),
    _finding(
        "Known-vulnerable version: Apache/2.4.49 (CVE-2021-41773)",
        cve="CVE-2021-41773",
        cwe="CWE-22",
        severity="critical",
        test_class="banner_disclosure",
    ),
    _finding(
        "Cookie set without Secure/HttpOnly/SameSite flags",
        evidence="Set-Cookie sid: missing Secure, HttpOnly\nSet-Cookie cart: missing SameSite",
        cwe="CWE-614",
        test_class="insecure_cookies",
    ),
    _finding(
        "CORS policy trusts any origin (reflects the Origin header)",
        param="origin",
        cwe="CWE-942",
        test_class="cors_misconfig",
    ),
    _finding(
        "Open redirect via parameter 'next'",
        param="next",
        endpoint="/login",
        cwe="CWE-601",
        test_class="open_redirect",
    ),
    _finding(
        "Unescaped reflection of parameter 'q'",
        param="q",
        endpoint="/search",
        cwe="CWE-79",
        test_class="input_reflection",
    ),
    _finding(
        "Parameter 'id' triggers a server error",
        param="id",
        cwe="CWE-20",
        test_class="input_reflection",
    ),
    _finding(
        "Sensitive file exposed: /.env",
        endpoint="/.env",
        cwe="CWE-538",
        test_class="sensitive_files",
    ),
    _finding(
        "Directory listing enabled at /images/",
        endpoint="/images/",
        cwe="CWE-548",
        test_class="directory_listing",
    ),
    _finding(
        "Verbose error message exposes internals",
        endpoint="(non-existent path)",
        cwe="CWE-209",
        test_class="verbose_errors",
    ),
    _finding("TRACE method enabled", param="TRACE", cwe="CWE-693", test_class="http_methods"),
    _finding(
        "State-changing HTTP methods advertised: DELETE, PUT",
        param="Allow",
        cwe="CWE-650",
        severity="info",
        test_class="http_methods",
    ),
    _finding(
        "HTTP is not redirected to HTTPS",
        param="http-redirect",
        cwe="CWE-319",
        test_class="transport_security",
    ),
    _finding(
        "Site served over cleartext HTTP",
        param="scheme",
        cwe="CWE-319",
        test_class="transport_security",
        base_url="http://shop.example.test:8080",
    ),
    _finding(
        "TLS certificate has expired",
        param="certificate-expired",
        cwe="CWE-324",
        test_class="tls_certificate",
    ),
    _finding(
        "TLS certificate expires soon",
        param="certificate-expiring",
        cwe="CWE-324",
        severity="low",
        test_class="tls_certificate",
    ),
    _finding(
        "TLS certificate is not yet valid",
        param="certificate-not-yet-valid",
        cwe="CWE-324",
        test_class="tls_certificate",
    ),
    _finding(
        "TLS certificate does not match the host name",
        param="hostname-mismatch",
        cwe="CWE-297",
        test_class="tls_certificate",
    ),
    _finding(
        "TLS certificate is not trusted (self-signed)",
        param="untrusted-chain",
        cwe="CWE-295",
        test_class="tls_certificate",
    ),
    _finding(
        "TLS certificate is signed with a weak algorithm (sha1)",
        param="weak-signature",
        cwe="CWE-328",
        test_class="tls_certificate",
    ),
    _finding(
        "Legacy protocol TLS 1.0 is accepted",
        param="tls1.0",
        cwe="CWE-326",
        test_class="tls_certificate",
    ),
    _finding(
        "Legacy protocol TLS 1.1 is accepted",
        param="tls1.1",
        cwe="CWE-326",
        test_class="tls_certificate",
        base_url="https://shop.example.test:8443",
    ),
    _finding(
        "No security.txt published",
        param="security.txt",
        endpoint="/.well-known/security.txt",
        severity="info",
        test_class="well_known_files",
    ),
    _finding(
        "robots.txt discloses sensitive-looking paths",
        param="disallow",
        endpoint="/robots.txt",
        cwe="CWE-200",
        severity="info",
        test_class="well_known_files",
    ),
    _finding(
        "Mixed content: HTTPS page loads resources over HTTP",
        param="mixed-content",
        endpoint="/shop",
        cwe="CWE-319",
        test_class="page_content",
    ),
    _finding(
        "Cross-origin scripts or styles loaded without Subresource Integrity",
        param="subresource-integrity",
        cwe="CWE-353",
        severity="low",
        test_class="page_content",
    ),
    _finding(
        "Authenticated page served without Cache-Control: no-store",
        param="cache-control",
        endpoint="/account",
        cwe="CWE-525",
        severity="low",
        test_class="page_content",
    ),
    _finding(
        "API documentation exposed: /v3/api-docs",
        param="api-docs",
        endpoint="/v3/api-docs",
        cwe="CWE-200",
        severity="low",
        test_class="api_exposure",
    ),
    _finding(
        "GraphQL introspection is enabled",
        param="introspection",
        endpoint="/api/graphql",
        cwe="CWE-200",
        severity="low",
        test_class="api_exposure",
    ),
    _finding(
        "Parameter 'id' causes a database error (possible SQL injection)",
        param="id",
        endpoint="/product",
        cwe="CWE-89",
        severity="high",
        test_class="input_reflection",
    ),
    _finding(
        "CORS origin check can be bypassed with a look-alike origin",
        param="origin-prefix",
        cwe="CWE-942",
        severity="high",
        test_class="cors_misconfig",
    ),
    _finding(
        "CORS policy trusts the site's own origin over cleartext HTTP",
        param="origin-cleartext",
        cwe="CWE-942",
        test_class="cors_misconfig",
    ),
    _finding(
        "Known-vulnerable JavaScript library: jQuery 1.12.4",
        param="js-library:jquery",
        endpoint="/assets/vendor.js",
        cve="CVE-2020-11022, CVE-2015-9251",
        cwe="CWE-1395",
        test_class="client_scripts",
    ),
    _finding(
        "Known-vulnerable JavaScript library: Lodash 4.17.15",
        param="js-library:lodash",
        endpoint="/shop",  # loaded from a CDN: filed under the page
        cve="CVE-2021-23337",
        cwe="CWE-1395",
        severity="high",
        test_class="client_scripts",
    ),
    _finding(
        "AWS access key ID exposed in a script the site serves",
        param="secret:aws_access_key",
        endpoint="/static/app.js",
        evidence="AKIAIO…FG (20 characters)  (in /static/app.js)",
        cwe="CWE-798",
        severity="high",
        test_class="client_scripts",
    ),
    _finding(
        "Private key exposed in the page source",
        param="secret:private_key",
        evidence="-----BEGIN RSA PRIVATE KEY----- …  (in /)",
        cwe="CWE-798",
        severity="high",
        test_class="client_scripts",
    ),
    _finding(
        "Source map exposed: /static/app.js.map",
        param="source-map",
        endpoint="/static/app.js.map",
        cwe="CWE-540",
        severity="low",
        test_class="client_scripts",
    ),
    _finding(
        "Forwarded host header is trusted (links are built from X-Forwarded-Host)",
        param="x-forwarded-host",
        cwe="CWE-644",
        test_class="host_header",
    ),
    _finding(
        "Form submits without an anti-CSRF token",
        param="anti-csrf-token",
        endpoint="/account",
        cwe="CWE-352",
        severity="low",
        test_class="page_content",
    ),
    # Seen in the scan's browser (app/scanning/framing.py): filed where the
    # missing header is, and told what the missing header is told.
    _finding(
        "Page is drawn inside a frame of another site (seen in the scan's browser)",
        param="x-frame-options",
        endpoint="/transfer",
        cwe="CWE-1021",
        test_class="security_headers",
    ),
]


# What the input tests file (app/scanning/input_tests.py). Their findings are
# looked for again by planning the same tests again, not by Retest.
INPUT_TESTS = [
    _finding(
        "Form is taken when another site sends it",
        param="anti-csrf-token",
        endpoint="/transfer",
        cwe="CWE-352",
        test_class="input_validation",
    ),
    _finding(
        "Stored value of 'comment' is written back unescaped",
        param="comment",
        endpoint="/comment",
        cwe="CWE-79",
        test_class="input_validation",
    ),
    _finding(
        "Field 'amount' takes values outside what it holds",
        param="amount",
        endpoint="/cart",
        cwe="CWE-1284",
        severity="low",
        test_class="input_validation",
    ),
    _finding(
        "Server takes a changed value for field 'unit_price', which its page fixes",
        param="unit_price",
        endpoint="/cart",
        cwe="CWE-472",
        test_class="input_validation",
    ),
]


# What the checks that ask as an account file (app/scanning/access_matrix.py,
# session_checks.py). Looked for again by a scan, not by Retest: one finding's
# retest has neither the accounts nor what each of them is shown.
ACCOUNT_CHECKS = [
    _finding(
        "Page behind the login is served without a session",
        endpoint="/account/export",
        cwe="CWE-306",
        test_class="access_matrix",
    ),
    _finding(
        "Page of a higher account is served to a lower one",
        endpoint="/admin/users",
        cwe="CWE-862",
        test_class="access_matrix",
    ),
    _finding(
        "Page of one account is served to another",
        endpoint="/orders/1041",
        cwe="CWE-639",
        test_class="access_matrix",
    ),
    # …and the same of an API's objects (app/scanning/api_objects.py).
    _finding(
        "Object of an account is served by the API without a session",
        param="id",
        endpoint="/api/files/{id}",
        cwe="CWE-306",
        test_class="access_matrix",
    ),
    _finding(
        "Object of a higher account is served to a lower one by the API",
        param="id",
        endpoint="/api/reports/{id}",
        cwe="CWE-862",
        test_class="access_matrix",
    ),
    _finding(
        "Object of one account is served to another by the API",
        param="id",
        endpoint="/api/orders/{id}",
        cwe="CWE-639",
        test_class="access_matrix",
    ),
    _finding(
        "API function lets another account change an object that is not its own",
        param="id",
        endpoint="/api/orders/{id}",
        cwe="CWE-639",
        test_class="api_access_control",
    ),
    _finding(
        "API function lets one account set another account's password",
        param="username",
        endpoint="/api/users/{username}/password",
        cwe="CWE-639",
        severity="critical",
        test_class="api_access_control",
    ),
    _finding(
        "API function lets another account remove an object that is not its own",
        param="id",
        endpoint="/api/orders/{id}",
        cwe="CWE-639",
        test_class="api_access_control",
    ),
    _finding(
        "Session is not renewed at sign-in",
        param="sid",
        endpoint="/login",
        cwe="CWE-384",
        test_class="session_management",
    ),
    _finding(
        "Session is still accepted after logout",
        endpoint="/logout",
        cwe="CWE-613",
        test_class="session_management",
    ),
    _finding(
        "Signed-in pages are served before the one-time code is given",
        endpoint="/dashboard",
        cwe="CWE-304",
        test_class="session_management",
    ),
    # …and a property the function's specification does not offer
    # (app/scanning/api_properties.py).
    _finding(
        "API function sets properties its specification does not offer",
        param="PUT id",
        endpoint="/api/profiles/{id}",
        cwe="CWE-915",
        test_class="api_access_control",
    ),
    # A higher account's functions that write, sent as a lower account
    # (app/scanning/function_writes.py).
    _finding(
        "API function lets a lower account make an account with a higher role",
        param="POST role",
        endpoint="/api/users",
        cwe="CWE-269",
        severity="high",
        test_class="api_access_control",
    ),
    _finding(
        "API function for a higher role is taken from a lower account",
        param="POST",
        endpoint="/api/articles",
        cwe="CWE-862",
        severity="medium",
        test_class="api_access_control",
    ),
    _finding(
        "API function that makes accounts is taken from a lower account",
        param="POST",
        endpoint="/api/members",
        cwe="CWE-862",
        test_class="api_access_control",
    ),
    _finding(
        "API function lets a lower account remove an account",
        param="DELETE id",
        endpoint="/api/users/{id}",
        cwe="CWE-862",
        severity="high",
        test_class="api_access_control",
    ),
    _finding(
        "API function lets a lower account raise an account's role",
        param="PUT role",
        endpoint="/api/users/{id}/role",
        cwe="CWE-269",
        severity="high",
        test_class="api_access_control",
    ),
    _finding(
        "API function removes an account without a session",
        param="DELETE id",
        endpoint="/api/users/{id}",
        cwe="CWE-306",
        severity="critical",
        test_class="api_access_control",
    ),
    # A recorded flow run with one thing wrong (app/scanning/flows.py).
    _finding(
        "Flow completes with a step left out",
        param="POST step",
        endpoint="/checkout/pay",
        cwe="CWE-841",
        test_class="business_flow",
    ),
    _finding(
        "Step that should happen once is taken twice",
        param="POST step",
        endpoint="/coupon",
        cwe="CWE-837",
        test_class="business_flow",
    ),
    _finding(
        "Step that should happen once is taken twice when sent at the same instant",
        param="POST step",
        endpoint="/coupon",
        cwe="CWE-362",
        test_class="business_flow",
    ),
    _finding(
        "Flow completes with a settled value changed",
        param="price",
        endpoint="/cart/add",
        cwe="CWE-472",
        test_class="business_flow",
    ),
    # The sign-in itself, sent wrong sign-ins (app/scanning/signin_tests.py).
    _finding(
        "Sign-in tells an existing user name from one that does not exist",
        param="username",
        endpoint="/login",
        cwe="CWE-204",
        test_class="brute_force",
    ),
    _finding(
        "Sign-in takes longer for a user name that exists",
        param="username",
        endpoint="/login",
        cwe="CWE-208",
        severity="low",
        test_class="brute_force",
    ),
    _finding(
        "Password reset tells an existing account from one that does not exist",
        param="email",
        endpoint="/forgot",
        cwe="CWE-204",
        test_class="brute_force",
    ),
    _finding(
        "One-time code can be tried again without limit",
        param="code",
        endpoint="/login/code",
        cwe="CWE-307",
        test_class="brute_force",
    ),
    _finding(
        "One-time code is not checked",
        param="code",
        endpoint="/login/code",
        cwe="CWE-304",
        severity="critical",
        test_class="brute_force",
    ),
    _finding(
        "Session token is not signed",
        param="token",
        endpoint="/api/login",
        cwe="CWE-347",
        severity="critical",
        test_class="session_management",
    ),
    _finding(
        "Session token is signed with a well-known secret",
        param="token",
        endpoint="/api/login",
        cwe="CWE-321",
        severity="critical",
        test_class="session_management",
    ),
    _finding(
        "Session token carries no expiry",
        param="token-expiry",
        endpoint="/api/login",
        cwe="CWE-613",
        severity="low",
        test_class="session_management",
    ),
    # A token the server did not sign (app/scanning/token_attacks.py).
    _finding(
        "API accepts a token re-signed with its own public key (algorithm confusion)",
        param="alg",
        endpoint="/api/me",
        cwe="CWE-347",
        severity="critical",
        test_class="api_access_control",
    ),
    _finding(
        "API reads a token's signing key from a path the token names (kid)",
        param="kid",
        endpoint="/api/me",
        cwe="CWE-347",
        severity="critical",
        test_class="api_access_control",
    ),
    _finding(
        "API accepts a token signed with a key the token itself carries (jwk)",
        param="jwk",
        endpoint="/api/me",
        cwe="CWE-347",
        severity="critical",
        test_class="api_access_control",
    ),
    _finding(
        "API fetches a token's signing keys from an address the token names",
        param="jku",
        endpoint="/api/me",
        cwe="CWE-347",
        severity="high",
        test_class="api_access_control",
    ),
    _finding(
        "API accepts a token that says it has expired",
        param="exp",
        endpoint="/api/me",
        cwe="CWE-613",
        test_class="api_access_control",
    ),
    _finding(
        "Token with a changed account claim is served another account's data",
        param="claims",
        endpoint="/api/me",
        cwe="CWE-347",
        severity="critical",
        test_class="api_access_control",
    ),
    _finding(
        "API accepts a token with any signature once its header is changed",
        param="alg (any signature)",
        endpoint="/api/me",
        cwe="CWE-347",
        severity="critical",
        test_class="api_access_control",
    ),
    _finding(
        "API accepts a token signed with an empty secret",
        param="alg (empty secret)",
        endpoint="/api/me",
        cwe="CWE-347",
        severity="critical",
        test_class="api_access_control",
    ),
    # How long a session lasts and what names it (app/scanning/session_lifetime.py).
    _finding(
        "Earlier session stays signed in after another sign-in, and no page says so",
        param="concurrent-sessions",
        endpoint="/dashboard",
        cwe="CWE-613",
        severity="info",
        test_class="session_management",
    ),
    _finding(
        "Session is still signed in after a stated time without a request",
        param="idle-session",
        endpoint="/dashboard",
        cwe="CWE-613",
        severity="low",
        test_class="session_management",
    ),
    _finding(
        "Session stays signed in after the account's password is changed",
        param="password-change",
        endpoint="/me",
        cwe="CWE-613",
        test_class="api_access_control",
    ),
    _finding(
        "Session identifier counts upwards from one sign-in to the next",
        param="sid (counts)",
        endpoint="/login",
        cwe="CWE-330",
        severity="high",
        test_class="session_management",
    ),
    _finding(
        "Session identifier differs in only a few characters between sign-ins",
        param="sid (alike)",
        endpoint="/login",
        cwe="CWE-330",
        test_class="session_management",
    ),
    _finding(
        "Session identifier holds the account's name",
        param="sid (names the account)",
        endpoint="/login",
        cwe="CWE-330",
        test_class="session_management",
    ),
    _finding(
        "Session identifier holds the time it was made",
        param="sid (holds a time)",
        endpoint="/login",
        cwe="CWE-330",
        severity="low",
        test_class="session_management",
    ),
    _finding(
        "Remember-me cookie holds the account's password",
        param="remember (password)",
        endpoint="/login",
        cwe="CWE-539",
        severity="high",
        test_class="session_management",
    ),
    _finding(
        "Remember-me cookie holds the account's name in a readable form",
        param="remember (user name)",
        endpoint="/login",
        cwe="CWE-539",
        severity="low",
        test_class="session_management",
    ),
    _finding(
        "Remember-me cookie is set without a flag the session cookie has",
        param="remember (flags)",
        endpoint="/login",
        cwe="CWE-1004",
        severity="low",
        test_class="session_management",
    ),
    # The sign-in's authorization request (app/scanning/signin_flow.py).
    _finding(
        "Sign-in's authorization request carries neither state nor a code challenge",
        param="state",
        endpoint="https://id.example.test/authorize",
        cwe="CWE-352",
        severity="low",
        test_class="session_management",
    ),
    _finding(
        "Sign-in uses the implicit flow: the access token comes back in the address",
        param="response_type",
        endpoint="https://id.example.test/authorize",
        cwe="CWE-522",
        severity="low",
        test_class="session_management",
    ),
    _finding(
        "Sign-in redeems its code in the browser without a code challenge (PKCE)",
        param="code_challenge",
        endpoint="/oauth/authorize",
        cwe="CWE-294",
        test_class="session_management",
    ),
    _finding(
        "Authorization endpoint redirects to an address that is not the client's",
        param="redirect_uri",
        endpoint="/oauth/authorize",
        cwe="CWE-601",
        severity="high",
        test_class="session_management",
    ),
    _finding(
        "Authorization endpoint redirects to a path beside the client's own",
        param="redirect_uri (path)",
        endpoint="/oauth/authorize",
        cwe="CWE-601",
        test_class="session_management",
    ),
    # A page under a name a cache keeps (app/scanning/cache_deception.py).
    _finding(
        "Page of an account is served to a visitor under a name a cache keeps",
        param="cache-deception",
        endpoint="/account",
        cwe="CWE-524",
        test_class="access_matrix",
    ),
    _finding(
        "Page of an account is served under a name a cache keeps, with headers that allow it",
        param="cache-deception",
        endpoint="/account",
        cwe="CWE-524",
        severity="low",
        test_class="access_matrix",
    ),
]


def test_the_advice_for_the_session_token_and_sign_in_findings_is_each_its_own() -> None:
    by_title = {f["title"]: mitigation_for(f, None, "en") for f in ACCOUNT_CHECKS}
    assert all(m["source"] == "playbook" for m in by_title.values())
    # One token playbook, a first step for each way a forged token was taken.
    forged = [
        by_title[t]
        for t in by_title
        if t.startswith(("API accepts a token", "API reads a token", "API fetches a token"))
        or t.startswith("Token with a changed")
    ]
    assert len(forged) == 8 and len({m["short_term"] for m in forged}) == 8
    assert len({m["permanent_fix"] for m in forged}) == 1
    assert "the forged token of the finding" in forged[0]["verify"][0]["run"]
    # A session that outlives its time, and one that outlives its password.
    idle = by_title["Session is still signed in after a stated time without a request"]
    changed = by_title["Session stays signed in after the account's password is changed"]
    assert idle["short_term"] != changed["short_term"]
    assert "left unused for the time" in idle["verify"][0]["run"]
    assert "opened before the change" in changed["verify"][0]["run"]
    # The cookie is named, without what the finding adds to tell its kinds apart.
    counts = by_title["Session identifier counts upwards from one sign-in to the next"]
    assert "'sid'" in counts["action"] and "(counts)" not in counts["action"]
    kept = by_title["Remember-me cookie holds the account's password"]
    assert "'remember'" in kept["action"] and "change its password" in kept["short_term"]
    flags = by_title["Remember-me cookie is set without a flag the session cookie has"]
    assert flags["short_term"] != kept["short_term"]
    # A sign-in's request: three leads, three first steps and three checks.
    ours = ("Sign-in's auth", "Sign-in uses", "Sign-in redeems")
    flow = [by_title[t] for t in by_title if t.startswith(ours)]
    assert len({m["short_term"] for m in flow}) == 3
    assert len({m["verify"][0]["expect"] for m in flow}) == 3
    there = by_title["Authorization endpoint redirects to an address that is not the client's"]
    assert "/oauth/authorize" in there["title"]
    assert "redirect_uri=https://example.org/" in there["verify"][0]["run"]
    served = by_title["Page of an account is served to a visitor under a name a cache keeps"]
    lead = by_title[
        "Page of an account is served under a name a cache keeps, with headers that allow it"
    ]
    assert "/account" in served["title"] and "/account/check.css" in served["verify"][0]["run"]
    assert served["short_term"] != lead["short_term"] and "Confirm it first" in lead["short_term"]
    # In Indonesian too, and information is told that it is information.
    two = by_title["Earlier session stays signed in after another sign-in, and no page says so"]
    assert "this is information" in two["short_term"]
    for f in ACCOUNT_CHECKS:
        m = mitigation_for(f, None, "id")
        assert m["title"] != mitigation_for(f, None, "en")["title"], f["title"]


# What the test of an API function's body files (app/scanning/api_attacks.py).
API_WRITES = [
    _finding(
        "API function accepts values its specification forbids in field 'ship.seats'",
        param="ship.seats",
        endpoint="/api/bookings",
        cwe="CWE-1284",
        evidence="PUT /api/bookings — field 'ship.seats'\n- below_min: sent 0 -> HTTP 201",
        test_class="api_input_validation",
    ),
]


@pytest.mark.parametrize("lang", ["en", "id"])
def test_the_advice_for_an_api_field_is_the_request_that_showed_it(lang: str) -> None:
    m = mitigation_for(API_WRITES[0], None, lang)
    assert m["source"] == "playbook" and "'ship.seats'" in m["title"]
    for field in ("title", "short_term", "permanent_fix", "action"):
        assert m[field].strip() and not m[field].startswith("mit."), m[field]
        assert not re.search(r"\{[a-z_]+\}", m[field]), m[field]
    run = m["verify"][0]["run"]
    assert run.startswith("curl ") and "-X PUT https://shop.example.test/api/bookings" in run
    assert "-H 'Content-Type: application/json'" in run and '"seats"' in run


@pytest.mark.parametrize("f", INPUT_TESTS + ACCOUNT_CHECKS, ids=lambda f: f["title"][:40])
@pytest.mark.parametrize("lang", ["en", "id"])
def test_every_input_test_finding_gets_specific_complete_advice(f: dict, lang: str) -> None:
    m = mitigation_for(f, None, lang)
    assert m["source"] == "playbook"
    for field in ("title", "short_term", "permanent_fix", "action"):
        assert m[field].strip(), field
        assert not m[field].startswith("mit."), m[field]
        assert not re.search(r"\{[a-z_]+\}", m[field]), m[field]
    assert m["references"] and all(r.startswith("https://") for r in m["references"])
    runnable = [v for v in m["verify"] if v["run"]]
    assert runnable and all(v["run"].startswith("curl ") and v["expect"] for v in runnable)
    # No Retest for these: the same tests are planned again.
    assert not any("Retest" in v["expect"] for v in m["verify"])


def test_the_advice_for_an_account_finding_follows_what_was_found() -> None:
    by_title = {f["title"]: mitigation_for(f, None, "en") for f in ACCOUNT_CHECKS}
    nobody = by_title["Page behind the login is served without a session"]
    lower = by_title["Page of a higher account is served to a lower one"]
    assert "/account/export" in nobody["title"] and "Require a session" in nobody["short_term"]
    assert "Cookie" not in nobody["verify"][0]["run"]  # asked for with no session at all
    assert "the other account" in lower["verify"][0]["run"]
    assert "'sid'" in by_title["Session is not renewed at sign-in"]["action"]
    # An object: asked for as another account, with the method that showed it.
    read = by_title["Object of one account is served to another by the API"]
    assert "a session of another account" in read["verify"][0]["run"]
    assert "/api/orders/<id>" in read["title"] and "-X" not in read["verify"][0]["run"]
    open_ = by_title["Object of an account is served by the API without a session"]
    assert "Authorization" not in open_["verify"][0]["run"]
    written = by_title["API function lets another account change an object that is not its own"]
    assert "-X PUT" in written["verify"][0]["run"] and "overwrite" in written["short_term"]
    taken = by_title["API function lets one account set another account's password"]
    assert "take over" in taken["short_term"]
    gone = by_title["API function lets another account remove an object that is not its own"]
    assert "-X DELETE" in gone["verify"][0]["run"]
    # A flow: four findings, four first steps and four fixes, one playbook.
    flows = [by_title[t] for t in by_title if t.startswith(("Flow completes", "Step that"))]
    assert len({m["short_term"] for m in flows}) == 4
    assert len({m["permanent_fix"] for m in flows}) == 4
    assert "POST /checkout/pay" in by_title["Flow completes with a step left out"]["title"]
    changed = by_title["Flow completes with a settled value changed"]
    assert "-d price=0" in changed["verify"][0]["run"] and "'price'" in changed["permanent_fix"]
    raced = by_title["Step that should happen once is taken twice when sent at the same instant"]
    assert "unique constraint" in raced["permanent_fix"]
    filled = by_title["API function sets properties its specification does not offer"]
    assert "-X PUT" in filled["verify"][0]["run"] and "/api/profiles/<id>" in filled["title"]
    assert "an ordinary account" in filled["verify"][0]["run"]
    # A sign-in that gives names away: what is sent again is the form, and
    # each of the three is told its own first step.
    told = by_title["Sign-in tells an existing user name from one that does not exist"]
    assert "-X POST" in told["verify"][0]["run"] and "/login" in told["verify"][0]["run"]
    assert "username=<a name> -d password=wrong" in told["verify"][0]["run"]
    slow = by_title["Sign-in takes longer for a user name that exists"]
    reset = by_title["Password reset tells an existing account from one that does not exist"]
    assert "Confirm it first" in slow["short_term"] and "password" not in reset["verify"][0]["run"]
    assert len({told["short_term"], slow["short_term"], reset["short_term"]}) == 3
    assert "'email'" in reset["permanent_fix"]
    codes = by_title["One-time code can be tried again without limit"]
    assert "code=000000" in codes["verify"][0]["run"]
    assert codes["short_term"] != by_title["One-time code is not checked"]["short_term"]
    # One token playbook, three first steps.
    shorts = {by_title[t]["short_term"] for t in by_title if t.startswith("Session token")}
    assert len(shorts) == 3
    # And none of them is offered a retest it could not make.
    from app.scanning import retest

    for f in ACCOUNT_CHECKS:
        assert f["test_class"] not in retest._BASELINE_VALUES


def test_the_advice_for_a_field_names_the_field() -> None:
    by_cwe = {f["cwe"]: mitigation_for(f, None, "en") for f in INPUT_TESTS}
    assert "'unit_price'" in by_cwe["CWE-472"]["title"]
    assert "-d unit_price=1" in by_cwe["CWE-472"]["verify"][0]["run"]
    assert "'amount'" in by_cwe["CWE-1284"]["action"]
    assert "'comment'" in by_cwe["CWE-79"]["title"]
    assert "Jangan ambil 'unit_price'" in mitigation_for(INPUT_TESTS[3], None, "id")["title"]


@pytest.mark.parametrize("f", BUILT_IN, ids=lambda f: f["title"][:40])
@pytest.mark.parametrize("lang", ["en", "id"])
def test_every_built_in_finding_gets_specific_complete_advice(f: dict, lang: str) -> None:
    m = mitigation_for(f, None, lang)
    assert m["source"] in ("header", "component", "playbook")  # never the generic fallback
    for field in ("title", "short_term", "permanent_fix", "action"):
        assert m[field].strip(), field
        # An untranslated key or an unfilled placeholder must never reach a reader.
        assert not m[field].startswith("mit."), m[field]
        assert not re.search(r"\{[a-z_]+\}", m[field]), m[field]
    assert m["references"] and all(r.startswith("https://") for r in m["references"])
    # A way to check the fix, ending with the in-app retest.
    assert m["verify"][-1]["run"] == "" and "Retest" in m["verify"][-1]["expect"]
    runnable = [v for v in m["verify"] if v["run"]]
    assert runnable and all(v["run"].startswith("curl ") and v["expect"] for v in runnable)


def test_every_playbook_string_is_translated() -> None:
    for key, entry in STRINGS.items():
        assert entry.get("en") and entry.get("id"), key
        # Both languages take the same placeholders.
        assert set(re.findall(r"\{(\w+)\}", entry["en"])) == set(
            re.findall(r"\{(\w+)\}", entry["id"])
        ), key


def test_advice_names_what_was_found() -> None:
    by_title = {f["title"]: mitigation_for(f, None, "en") for f in BUILT_IN}
    cookie = by_title["Cookie set without Secure/HttpOnly/SameSite flags"]
    assert "sid, cart" in cookie["title"] and "sid, cart" in cookie["action"]
    assert "'next'" in by_title["Open redirect via parameter 'next'"]["title"]
    assert "/.env" in by_title["Sensitive file exposed: /.env"]["action"]
    upgrade = by_title["Known-vulnerable version: Apache/2.4.49 (CVE-2021-41773)"]
    assert upgrade["title"] == "Upgrade Apache/2.4.49 to a fixed release"
    assert upgrade["references"] == ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"]


def test_verification_commands_point_at_the_finding() -> None:
    by_title = {f["title"]: mitigation_for(f, None, "en") for f in BUILT_IN}
    run = lambda title: by_title[title]["verify"][0]["run"]  # noqa: E731
    assert run("Open redirect via parameter 'next'") == (
        "curl -sI 'https://shop.example.test/login?next=https://example.org/' | grep -i '^location'"
    )
    assert "https://shop.example.test/.env" in run("Sensitive file exposed: /.env")
    assert "-X TRACE https://shop.example.test/" in run("TRACE method enabled")
    assert "-H 'Origin: https://attacker.example'" in run(
        "CORS policy trusts any origin (reflects the Origin header)"
    )
    # The transport check is about plain HTTP on the default port, whatever the target's.
    assert "http://shop.example.test/" in run("Site served over cleartext HTTP")


def test_tls_advice_follows_the_problem_found() -> None:
    by_param = {f["param"]: mitigation_for(f, None, "en") for f in BUILT_IN if f["param"]}
    assert by_param["certificate-expired"]["title"] == (
        "Renew the TLS certificate for shop.example.test"
    )
    assert by_param["certificate-expiring"]["title"] == by_param["certificate-expired"]["title"]
    assert "names shop.example.test" in by_param["hostname-mismatch"]["title"]
    assert "trusted authority" in by_param["untrusted-chain"]["title"]
    assert "SHA-256" in by_param["weak-signature"]["action"]
    # Each problem gets its own first step, one lasting fix.
    shorts = {by_param[p]["short_term"] for p in ("certificate-expired", "hostname-mismatch")}
    shorts |= {by_param[p]["short_term"] for p in ("untrusted-chain", "weak-signature")}
    assert len(shorts) == 4
    assert (
        by_param["untrusted-chain"]["permanent_fix"]
        == (by_param["certificate-expired"]["permanent_fix"])
    )
    assert by_param["certificate-expired"]["verify"][0]["run"].startswith(
        "curl -sSv -o /dev/null https://shop.example.test/ 2>&1 | grep -i 'expire date"
    )
    # The protocol playbook names the version, and probes the target's own port.
    assert by_param["tls1.0"]["title"] == "Disable TLS 1.0"
    assert by_param["tls1.0"]["verify"][0]["run"] == (
        "curl -sS -o /dev/null --tlsv1.0 --tls-max 1.0 https://shop.example.test/"
    )
    assert by_param["tls1.1"]["verify"][0]["run"] == (
        "curl -sS -o /dev/null --tlsv1.1 --tls-max 1.1 https://shop.example.test:8443/"
    )
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in by_param["tls1.1"]["code_example"]


def test_new_check_advice_points_at_the_finding() -> None:
    by_title = {f["title"]: mitigation_for(f, None, "en") for f in BUILT_IN}
    run = lambda title: by_title[title]["verify"][0]["run"]  # noqa: E731
    assert run("No security.txt published") == (
        "curl -s https://shop.example.test/.well-known/security.txt"
    )
    assert (
        "Contact: mailto:security@shop.example.test"
        in (by_title["No security.txt published"]["code_example"])
    )
    assert run("robots.txt discloses sensitive-looking paths") == (
        "curl -s https://shop.example.test/robots.txt"
    )
    assert run("Mixed content: HTTPS page loads resources over HTTP").startswith(
        "curl -s https://shop.example.test/shop | grep -io "
    )
    docs = by_title["API documentation exposed: /v3/api-docs"]
    assert docs["title"] == "Restrict access to the API documentation at /v3/api-docs"
    assert "https://shop.example.test/v3/api-docs" in docs["verify"][0]["run"]
    assert "location = /v3/api-docs {" in docs["code_example"]
    graphql = by_title["GraphQL introspection is enabled"]
    assert graphql["verify"][0]["run"] == (
        "curl -s 'https://shop.example.test/api/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D'"
    )
    cache = by_title["Authenticated page served without Cache-Control: no-store"]
    assert "https://shop.example.test/account" in cache["verify"][0]["run"]
    assert "no-store" in cache["code_example"]
    # An informational finding with a playbook still gets one, not the generic note.
    assert by_title["No security.txt published"]["source"] == "playbook"


def test_verification_command_quotes_hostile_values() -> None:
    f = _finding("Open redirect via parameter 'next'", param="next", endpoint="/a'; rm -rf ~ #")
    cmd = mitigation_for(f, None, "en")["verify"][0]["run"]
    # The endpoint sits inside one shell word; it cannot end the quoting.
    assert cmd.startswith("curl -sI 'https://shop.example.test/a'\"'\"'; rm -rf ~ #?next=")


def test_shared_cwe_no_longer_means_shared_advice() -> None:
    """CWE-1021 used to send every one of these to the clickjacking guide."""
    clickjacking = {
        "cwe": "CWE-1021",
        "stack": "generic",
        "title": "Clickjacking",
        "summary": "",
        "short_term": "Add X-Frame-Options.",
        "permanent_fix": "frame-ancestors.",
        "code_example": "",
        "code_language": "",
        "references": [],
    }
    titles = set()
    for header in (
        "content-security-policy",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
    ):
        f = _finding(f"Missing security header: {header}", param=header, cwe="CWE-1021")
        titles.add(mitigation_for(f, clickjacking, "en")["title"])
    assert len(titles) == 3 and "Clickjacking" not in titles


def test_weak_header_says_what_is_wrong_and_what_to_send() -> None:
    m = mitigation_for(BUILT_IN[1], None, "en")
    assert m["source"] == "header"
    assert m["title"] == "Correct the Strict-Transport-Security value"
    assert "max-age=60 is short" in m["summary"]  # the check's own diagnosis
    assert "max-age=31536000" in m["action"]


def test_csp_advice_warns_to_roll_out_in_report_only() -> None:
    assert "Report-Only" in mitigation_for(BUILT_IN[0], None, "en")["permanent_fix"]


@pytest.mark.parametrize("stack", STACKS)
def test_code_example_follows_the_stack(stack: str) -> None:
    header = mitigation_for(BUILT_IN[0], None, "en", stack)
    cookie = mitigation_for(BUILT_IN[4], None, "en", stack)
    assert header["code_example"] and "Content-Security-Policy" in header["code_example"]
    assert cookie["code_example"] and cookie["code_language"]
    if stack != "generic":
        generic = mitigation_for(BUILT_IN[4], None, "en")
        assert cookie["code_example"] != generic["code_example"]


def test_snippet_tables_cover_every_stack_or_fall_back() -> None:
    for table in (snippets.COOKIE, snippets.XSS, snippets.ERRORS, snippets.REDIRECT):
        assert set(table) == set(STACKS)
    assert "generic" in snippets.CORS and set(snippets.CORS) <= set(STACKS)


def test_engine_advice_is_kept_beside_a_more_specific_source() -> None:
    f = _finding(
        "Known-vulnerable version: nginx/1.3.9 (CVE-2013-2028)",
        cve="CVE-2013-2028",
        remediation="Upgrade to nginx 1.4.1 or later.",
        references=["https://nginx.org/en/security_advisories.html"],
    )
    m = mitigation_for(f, None, "en")
    assert m["source"] == "component"
    assert m["engine_advice"] == "Upgrade to nginx 1.4.1 or later."
    assert "https://nginx.org/en/security_advisories.html" in m["references"]
    # When the engine's text IS the advice, it is not repeated.
    only = mitigation_for(_finding("Odd thing", remediation="Patch it."), None, "en")
    assert only["source"] == "engine" and only["engine_advice"] == ""


def test_manual_finding_uses_the_library_and_is_not_offered_a_retest() -> None:
    guide = next(g for g in _GUIDES if g["cwe"] == "CWE-89")
    as_dict = {**guide, "stack": guide["stack"].value}
    m = mitigation_for(_finding("SQL injection in /orders", cwe="CWE-89"), as_dict, "en")
    assert m["source"] == "library" and "parameterized" in m["permanent_fix"]
    assert m["verify"] == []  # no built-in check to re-run


def test_library_covers_the_common_manual_weaknesses_once_each() -> None:
    keys = [(g["cwe"], g["stack"]) for g in _GUIDES]
    assert len(keys) == len(set(keys))
    generic = {g["cwe"] for g in _GUIDES if g["stack"] == ResolutionStack.GENERIC}
    for cwe in ("CWE-89", "CWE-78", "CWE-352", "CWE-639", "CWE-862", "CWE-918", "CWE-798"):
        assert cwe in generic, cwe
    for g in _GUIDES:
        assert g["title"] and g["short_term"] and g["permanent_fix"], g["cwe"]
        assert all(r.startswith("https://") for r in g["references"])


# ── API ──────────────────────────────────────────────────────────────────────


def _manual(client, target_id, **body) -> dict:
    r = client.post(f"/api/targets/{target_id}/findings", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def test_finding_remediation_endpoint(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    f = _manual(
        client,
        target.id,
        title="Open redirect via parameter 'return_to'",
        cwe="CWE-601",
        endpoint="/sso",
        param="return_to",
        severity="medium",
    )
    r = client.get(f"/api/findings/{f['id']}/remediation")
    assert r.status_code == 200, r.text
    m = r.json()
    assert m["source"] == "playbook" and m["source_label"] == "Tailored to this finding"
    assert m["title"] == "Validate the 'return_to' redirect target"
    assert m["stack"] == m["target_stack"] == "generic"
    assert m["verify"][0]["run"].startswith("curl -sI 'https://api.example.test/sso?return_to=")
    assert all(v["run"] for v in m["verify"])  # a manual finding has no in-app retest

    # Preview another stack's example without changing the target.
    dotnet = client.get(f"/api/findings/{f['id']}/remediation?stack=dotnet").json()
    assert dotnet["stack"] == "dotnet" and dotnet["target_stack"] == "generic"
    assert "Url.IsLocalUrl" in dotnet["code_example"]

    # Bahasa Indonesia, as the reports can be.
    indo = client.get(f"/api/findings/{f['id']}/remediation?lang=id").json()
    assert indo["title"].startswith("Validasi") and indo["source_label"].startswith("Disesuaikan")
    assert client.get(f"/api/findings/{f['id']}/remediation?lang=xx").status_code == 422


def test_target_stack_can_be_set_and_drives_the_advice(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    f = _manual(
        client, target.id, title="Cookie set without Secure/HttpOnly/SameSite flags", cwe="CWE-614"
    )
    r = client.patch(f"/api/targets/{target.id}", json={"tech_stack": "python"})
    assert r.status_code == 200 and r.json()["tech_stack"] == "python"
    m = client.get(f"/api/findings/{f['id']}/remediation").json()
    assert m["stack"] == m["target_stack"] == "python"
    assert "SESSION_COOKIE_SECURE" in m["code_example"]
    assert (
        client.patch(f"/api/targets/{target.id}", json={"tech_stack": "cobol"}).status_code == 422
    )


def test_library_guide_for_a_manual_weakness_reaches_the_app(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    f = _manual(client, target.id, title="Order export leaks other tenants", cwe="CWE-639")
    m = client.get(f"/api/findings/{f['id']}/remediation").json()
    assert m["source"] == "library" and m["title"].startswith("Insecure direct object reference")
    assert m["verify"] == []


def test_remediation_needs_read_access_to_the_finding(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    f = _manual(client, target.id, title="TRACE method enabled", cwe="CWE-693")
    client.post("/api/auth/logout")
    assert client.get(f"/api/findings/{f['id']}/remediation").status_code == 401
