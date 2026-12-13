"""Every route declares who may call it.

Roadmap P0-12, matrix row E4 (ASVS 5.0.0 V8.2.1: "the application ensures
that function-level access is restricted to consumers with explicit
permissions"). A route with no dependency is public, and nothing used to
say so: a handler added without ``require(...)`` would have been open to
every signed-in account, or to everyone, and no test would have failed.

Here every route of the API is one of three things, and the two that are
not a permission are lists a person reads and signs off:

  - it names a permission (``require`` / ``require_any``, app/deps.py);
  - it is for any signed-in account, about that account's own things;
  - it is reached without a session, and says here what stands in its place.

A new route lands in neither list, so it names a permission or this fails.
"""

from __future__ import annotations

from app.deps import get_current_user, get_enrolled_user, get_signed_in_user
from tests.test_api_tokens import _all_api_routes

# Any signed-in account, for what is its own or the installation's face.
SIGNED_IN_ONLY = {
    # One's own account.
    "GET /auth/me": "who is signed in",
    "POST /auth/password": "one's own password, with the current one",
    "POST /auth/step-up": "confirming who is signed in, with a code or the password",
    "POST /auth/second-factor/enrol": "one's own second factor",
    "POST /auth/second-factor/confirm": "one's own second factor",
    "POST /auth/second-factor/disable": "one's own second factor, with a code",
    "POST /auth/second-factor/recovery-codes": "one's own recovery codes, with a code",
    "GET /auth/personal-data": "what is held about the person who asks",
    "GET /auth/sessions": "one's own open sessions",
    "POST /auth/sessions/end-others": "one's own other sessions, with a recent sign-in",
    "POST /auth/sessions/{session_id}/end": "one's own session, with a recent sign-in",
    # One's own API tokens: a token carries no more than its owner's role.
    "GET /tokens": "one's own tokens",
    "POST /tokens": "one's own token",
    "DELETE /tokens/{token_id}": "one's own token (another's: users:manage, in the handler)",
    # A file sent in pieces belongs to whoever started it; the route that
    # then uses the upload asks for its own permission.
    "POST /uploads": "one's own staged upload",
    "PUT /uploads/{upload_id}": "one's own staged upload",
    "DELETE /uploads/{upload_id}": "one's own staged upload",
    # What the installation is: version, editions, names of frameworks.
    "GET /system/about": "version and engines, no project data",
    "GET /system/compliance-frameworks": "the catalog of framework names",
    "GET /system/standards": "the standards files installed: names, versions, digests",
    "GET /system/entitlements": "what the license allows (staff only, in its own dependency)",
}

# No session: what stands in its place.
NO_SESSION = {
    "GET /live": "process liveness with no dependency checks",
    "GET /ready": "database readiness without connection details",
    "GET /health": "backward-compatible readiness probe",
    "GET /auth/config": "which sign-in methods the page offers",
    "POST /auth/login": "the sign-in itself: password, lockout, rate limit",
    "POST /auth/login/second-factor": "the second step of sign-in, with the first step's ticket",
    "POST /auth/logout": "ends the session it is sent with",
    "GET /auth/oidc/login": "redirects to the identity provider",
    "GET /auth/oidc/callback": "the provider's answer, checked against state and signature",
    "GET /auth/saml/login": "redirects to the identity provider",
    "GET /auth/saml/metadata": "this service provider's public metadata",
    "POST /auth/saml/acs": "the provider's signed assertion",
    "POST /mcp": "agent access: its own caller check, a token and the switch (app/agent_mcp.py)",
}


def _calls(dependant):
    for d in dependant.dependencies:
        yield d.call
        yield from _calls(d)


def _sorted_routes() -> tuple[set[str], set[str], set[str]]:
    with_permission: set[str] = set()
    signed_in: set[str] = set()
    open_: set[str] = set()
    for route in _all_api_routes():
        calls = list(_calls(route.dependant))
        named = any(
            getattr(c, "__rs_permissions__", ()) or getattr(c, "__rs_any_permissions__", ())
            for c in calls
        )
        session = any(c in (get_current_user, get_enrolled_user, get_signed_in_user) for c in calls)
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            key = f"{method} {route.path}"
            (with_permission if named else signed_in if session else open_).add(key)
    return with_permission, signed_in, open_


def test_every_route_names_a_permission_or_is_on_a_list_with_its_reason() -> None:
    with_permission, signed_in, open_ = _sorted_routes()
    assert signed_in == set(SIGNED_IN_ONLY), sorted(signed_in ^ set(SIGNED_IN_ONLY))
    assert open_ == set(NO_SESSION), sorted(open_ ^ set(NO_SESSION))
    # The rest, which is nearly all of it, names a permission.
    assert len(with_permission) >= 323
    assert all(reason for reason in (SIGNED_IN_ONLY | NO_SESSION).values())


def test_the_lists_hold_nothing_that_changes_a_project() -> None:
    """What needs no permission is about an account or the installation:
    no address on either list names a project, a target, a finding or a scan."""
    for key in SIGNED_IN_ONLY | NO_SESSION:
        assert not any(
            name in key for name in ("{project_id}", "{target_id}", "{finding_id}", "{scan_id}")
        ), key
