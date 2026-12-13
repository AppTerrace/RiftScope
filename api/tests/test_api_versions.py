"""Older versions of an API (app/scanning/api_versions.py, API9:2023): an
older version that answers without the sign-in the current one asks for is
found at a lab API and not at its hardened twin, and an older version that
simply still answers is reported as a fact. The lab API is a handler in this
process; only GETs are sent, and only to the addresses the run already knew,
at other versions."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest

from app import methodology, top10
from app.enums import Confidence, Severity, TargetAuthKind, TestClass
from app.reporting.mitigation import mitigation_for
from app.scanning import api_versions, check_registry, checks
from app.scanning.api_attacks import ApiFunction
from app.scanning.auth import AuthSession, AuthSpec
from app.scanning.checks import CheckContext, run_check
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient

from .test_scan_checks import NOW

HOST = "api.example.test"
BASE = f"https://{HOST}"
SERVED = "api_exposure.old_version_served"
BYPASS = "api_exposure.old_version_skips_sign_in"
ORDERS = json.dumps([{"id": 7, "owner": "ada", "total": 120}, {"id": 8, "owner": "bo", "total": 5}])
COOKIE = AuthSpec(kind=TargetAuthKind.COOKIE, static_cookie="session=s3ss")


RETIRED_PAGE = (
    "<!doctype html><html><head><title>Orders API</title></head><body><main>"
    + "<p>This version of the Orders API has been replaced. Please read the guide.</p>" * 12
    + "</main></body></html>"
)


class Api:
    """A lab API at version 3. ``old`` says what its versions 1 and 2 do:
    "open" (answer anyone), "same" (ask for the session, as version 3 does),
    "gone" (410), "notice" (a 200 that says the version is retired), "empty"
    (a 200 with an empty list to anyone), "page" (a page of HTML to anyone).
    ``public`` makes version 3 itself answer anyone; ``any_version`` makes
    the server ignore the number in the path; ``gate`` puts a sign-in in
    front of every path that, once passed, answers any version."""

    def __init__(
        self, old: str, *, public: bool = False, any_version: bool = False, gate: bool = False
    ) -> None:
        self.old, self.public, self.any_version, self.gate = old, public, any_version, gate
        self.asked: list[tuple[str, str, bool]] = []

    def __call__(self, method, url, timeout, headers=None, body=None):
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        signed_in = "session=s3ss" in headers.get("cookie", "")
        path = url.removeprefix(BASE)
        self.asked.append((method, path, signed_in))
        json_type = {"Content-Type": "application/json"}
        if self.gate and not signed_in:
            return 401, json_type, '{"error": "sign in"}'
        if path.startswith("/docs/"):
            return 200, {"Content-Type": "text/html"}, RETIRED_PAGE
        found = api_versions._VERSION.search(path)
        if found is None or not path.endswith("/orders"):
            return 404, json_type, '{"error": "not found"}'
        version = int(found.group(1))
        if version > 3 and not (self.any_version or self.gate):
            return 404, json_type, '{"error": "not found"}'
        current = version >= 3 or self.any_version
        how = ("open" if self.public else "same") if current else self.old
        if how == "gone":
            return 410, json_type, '{"error": "this version was retired"}'
        if how == "notice":
            return 200, json_type, '{"message": "v1 is deprecated, upgrade to v3"}'
        if how == "empty":
            return 200, json_type, "[]"
        if how == "page":
            return 200, {"Content-Type": "text/html"}, RETIRED_PAGE
        if how == "same" and not signed_in:
            return 401, json_type, '{"error": "sign in"}'
        return 200, json_type, ORDERS


def _client(api: Api, auth: AuthSpec | None = None) -> ScopedHttpClient:
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=api,
        now=lambda: NOW,
        auth=AuthSession(auth, BASE) if auth is not None else None,
    )


def _scan(api: Api, auth: AuthSpec | None = None, known: str = "/api/v3/orders"):
    """A run that already read ``known`` (as its crawl would have)."""
    client = _client(api, auth)
    ctx = CheckContext()
    ctx.pages[BASE + known] = client.get(BASE + known)
    api.asked.clear()
    found = list(api_versions.check(client, f"{BASE}/", ctx))
    return found, ctx


def test_an_older_version_that_skips_the_sign_in_is_found() -> None:
    api = Api("open")
    found, _ctx = _scan(api)
    assert [f.check for f in found] == [BYPASS, BYPASS]
    assert [f.endpoint for f in found] == ["/api/v2/orders", "/api/v1/orders"]
    f = found[0]
    assert f.title == (
        "Older API version answers without the sign-in the current one asks for: /api/v2/orders"
    )
    assert (f.severity, f.cwe, f.param) == (Severity.HIGH, "CWE-288", "older-version")
    # The scan had no session to hold the two answers against each other:
    # a lead, and its text says so.
    assert f.confidence == Confidence.MEDIUM and "lead" in f.description.lower()
    assert "GET /api/v3/orders with no session -> HTTP 401" in f.evidence
    assert "GET /api/v2/orders with no session -> HTTP 200" in f.evidence
    assert checks._in_band(f.severity, f.cvss_vector)
    # GETs only, with no session, and of nothing but that address at other
    # versions: the current one, a made-up one, and the two older ones.
    assert api.asked == [
        ("GET", "/api/v3/orders", False),
        ("GET", "/api/v42/orders", False),
        ("GET", "/api/v2/orders", False),
        ("GET", "/api/v1/orders", False),
    ]


@pytest.mark.parametrize("old", ["same", "gone", "notice", "empty", "page"])
def test_the_hardened_twin_is_silent(old: str) -> None:
    # An older version that asks for the sign-in, is retired, says so in a
    # 200, or answers with nothing (an empty list, a page of HTML): nothing
    # handed to a visitor that the current version keeps from one.
    for auth in (None, COOKIE):
        found, _ctx = _scan(Api(old), auth)
        assert [f for f in found if f.check == BYPASS] == []
        if old != "same" or auth is None:
            assert found == []


def test_a_gate_that_answers_every_path_once_signed_in_is_not_an_older_version() -> None:
    # Every path is refused to a visitor, the made-up version too; with the
    # session every version answers. The made-up version is asked again with
    # the session before an older version is said to answer, and it answers.
    api = Api("same", gate=True)
    found, _ctx = _scan(api, COOKIE)
    assert found == []
    assert ("GET", "/api/v42/orders", True) in api.asked
    assert len(api.asked) <= api_versions.REQUESTS_PER_PATH


def test_a_page_of_the_site_is_not_taken_for_the_api() -> None:
    # A versioned page that answered in HTML is no address of the API: its
    # other versions are not asked.
    api = Api("open")
    found, _ctx = _scan(api, known="/docs/v2/guide")
    assert found == [] and api.asked == []


def test_with_a_session_the_two_answers_are_held_against_each_other() -> None:
    api = Api("open")
    found, _ctx = _scan(api, COOKIE)
    assert [f.check for f in found] == [BYPASS, BYPASS]
    # The current version answers the session with the same kind of thing
    # the older version hands to anyone: not a lead.
    assert {f.confidence for f in found} == {Confidence.HIGH}
    assert all("same kind of answer" in f.description for f in found)
    assert ("GET", "/api/v3/orders", True) in api.asked
    assert len(api.asked) <= api_versions.REQUESTS_PER_PATH


def test_an_older_version_that_still_answers_is_a_fact_and_not_a_weakness() -> None:
    # Everything is public: the older versions hand out nothing the current
    # one refuses.
    found, _ctx = _scan(Api("open", public=True))
    assert [(f.check, f.endpoint) for f in found] == [(SERVED, "/api/v2"), (SERVED, "/api/v1")]
    f = found[0]
    assert (f.severity, f.confidence, f.cwe) == (Severity.INFO, Confidence.HIGH, "CWE-0")
    assert f.evidence == "GET /api/v2/orders -> HTTP 200 with content"
    assert "no weakness by itself" in f.description and checks._in_band(f.severity, f.cvss_vector)
    # Older versions behind the same sign-in, seen with the scan's session
    # (and the made-up version, asked with it too, is not answered).
    found, _ctx = _scan(Api("same"), COOKIE)
    assert [(f.check, f.endpoint) for f in found] == [(SERVED, "/api/v2"), (SERVED, "/api/v1")]
    assert (
        found[0].evidence == "GET /api/v2/orders with the scan's session -> HTTP 200 with content"
    )
    # Retired versions: nothing to say.
    assert _scan(Api("gone", public=True))[0] == []


def test_a_server_that_ignores_the_version_is_left_alone() -> None:
    api = Api("open", public=True, any_version=True)
    found, _ctx = _scan(api)
    assert found == []
    # It stopped at the made-up version: the older ones were not asked.
    assert [path for _m, path, _s in api.asked] == ["/api/v3/orders", "/api/v42/orders"]


def test_only_what_the_run_knows_is_asked_and_within_the_plans_count() -> None:
    # Nothing versioned is known: nothing is asked.
    api = Api("open")
    client = _client(api)
    ctx = CheckContext()
    ctx.pages[f"{BASE}/"] = client.get(f"{BASE}/")
    api.asked.clear()
    assert list(api_versions.check(client, f"{BASE}/", ctx)) == [] and api.asked == []
    # Version 1 has no older version; another host's address is not the target's.
    ctx.pages[f"{BASE}/api/v1/orders"] = client.get(f"{BASE}/api/v1/orders")
    ctx.pages["https://other.example.test/api/v3/orders"] = ctx.pages[f"{BASE}/"]
    api.asked.clear()
    assert list(api_versions.check(client, f"{BASE}/", ctx)) == [] and api.asked == []
    # The functions of the target's description count, those that read and
    # have no placeholder; many addresses are cut to the bound.
    ctx.functions.extend(
        [ApiFunction("GET", f"/api/v3/things{n}/orders") for n in range(9)]
        + [ApiFunction("POST", "/api/v3/orders"), ApiFunction("GET", "/api/v3/orders/{id}")]
    )
    known = api_versions.known(f"{BASE}/", ctx)
    assert len(known) == api_versions.MAX_PATHS
    assert all(v.version == 3 and "{" not in v.url for v in known)
    api.asked.clear()
    list(api_versions.check(client, f"{BASE}/", ctx))
    assert {m for m, _p, _s in api.asked} == {"GET"}
    assert len(api.asked) <= api_versions.REQUEST_BOUND
    # Asked once a run: a second pass sends nothing.
    api.asked.clear()
    assert list(api_versions.check(client, f"{BASE}/", ctx)) == [] and api.asked == []


def test_the_stage_runs_it_and_the_registry_and_the_lists_know_the_findings() -> None:
    api = Api("open")
    client = _client(api)
    ctx = CheckContext()
    ctx.pages[f"{BASE}/api/v3/orders"] = client.get(f"{BASE}/api/v3/orders")
    found = [
        f
        for f in run_check(TestClass.API_EXPOSURE, client, f"{BASE}/", ctx)
        if f.param == "older-version"
    ]
    assert [f.check for f in found] == [BYPASS, BYPASS]
    for check in (SERVED, BYPASS):
        entry = check_registry.get(check)
        assert entry is not None and entry.test_class == TestClass.API_EXPOSURE.value
    # The weakness is read as the ninth entry of the API list (our choice,
    # version 2 of the choices table), and the catalogue files it there.
    assert top10.api_category("CWE-288") == "API9:2023"
    assert top10.derived("CWE-288", "A07:2021", api=True)[top10.API_2023] == (
        "API9:2023",
        top10.OURS,
        "CWE-288",
    )
    case = methodology.by_id()["API9:2023"]
    assert {s.key for s in case.sources} == {TestClass.API_EXPOSURE.value}
    assert ("older-version",) in {s.marks for s in case.sources}


@pytest.mark.parametrize("lang", ["en", "id"])
def test_both_findings_get_advice_of_their_own(lang: str) -> None:
    bypass = _scan(Api("open"))[0][0]
    served = _scan(Api("open", public=True))[0][0]
    titles = set()
    for f in (bypass, served):
        advice = mitigation_for(
            {
                "title": f.title,
                "description": f.description,
                "severity": f.severity.value,
                "cwe": f.cwe,
                "cve": "",
                "param": f.param,
                "endpoint": f.endpoint,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "references": [],
                "test_class": f.test_class,
                "base_url": BASE,
                "target_hostname": HOST,
            },
            None,
            lang,
        )
        assert advice["source"] == "playbook", f.title
        for field in ("title", "short_term", "permanent_fix", "action"):
            assert advice[field].strip() and not advice[field].startswith("mit."), field
        assert advice["verify"] and advice["verify"][0]["expect"]
        titles.add(advice["short_term"])
    assert len(titles) == 2  # what to do first differs between the two
