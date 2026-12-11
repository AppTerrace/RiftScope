"""Impact classes (app/scanning/impact.py): every check declares one, a plan
lists the classes it carries, and the scan's client holds each request to
them. docs/adr/0010; whole scans of a lab application are in
tests/test_impact_standin.py."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.enums import DestructiveClass, ScanIntensity, ScanProfile, TestClass
from app.scanning import composed, impact, planner, stages
from app.scanning.impact import Impact
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    EgressDenied,
    ImpactRefused,
    NonDestructiveViolation,
    ScopedHttpClient,
)

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
HOST = "shop.example.test"


def _client(*, keys: bool = False, carries=None, sent=None, **kw) -> ScopedHttpClient:
    """A client whose requests go nowhere: ``sent`` receives each one that
    would have left."""
    sent = sent if sent is not None else []

    def sender(method, url, timeout, headers=None, body=None):
        sent.append((method, url))
        return 200, {"Content-Type": "text/html"}, "ok"

    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=NOW - timedelta(days=1),
            window_end=NOW + timedelta(days=1),
            allow_destructive=keys,
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=sender,
        now=lambda: NOW,
        **kw,
    )
    client.carries = (
        frozenset(Impact(c) for c in carries)
        if carries is not None
        else frozenset(impact.SAFE | (impact.WRITES if keys else set()))
    )
    return client


# ── every check declares a class ─────────────────────────────────────────────


def test_everything_that_sends_for_a_scan_declares_an_impact_class() -> None:
    """A new check, class or engine has to say what its requests can do: one
    that does not is held to reading by the client, and fails here."""
    for tc in TestClass:
        assert tc.value in impact.DECLARED, tc.value
    for dc in DestructiveClass:
        assert dc.value in impact.DECLARED, dc.value
    for label in (stages.LOGIN_KEY, stages.CRAWL_KEY, composed.FAMILY):
        assert label in impact.DECLARED, label
    # …and nothing is declared that no run files a request under.
    known = (
        {t.value for t in TestClass}
        | {d.value for d in DestructiveClass}
        | {stages.LOGIN_KEY, stages.CRAWL_KEY, composed.FAMILY}
    )
    assert set(impact.DECLARED) == known
    assert impact.LOGIN == stages.LOGIN_KEY
    assert impact.CRAWL == stages.CRAWL_KEY
    assert impact.MODEL_REQUESTS == composed.FAMILY
    for label, declared in impact.DECLARED.items():
        assert declared.sends, label
        if declared.with_keys is not None:
            # A class rises to one that writes, never sideways.
            assert declared.with_keys in impact.WRITES, label
            assert declared.impact not in impact.WRITES, label


def test_a_name_nothing_declared_is_held_to_reading() -> None:
    assert impact.of("a_check_nobody_declared") == impact.UNDECLARED
    assert impact.UNDECLARED.in_scan(True) == Impact.READS


def test_no_intensity_runs_a_check_that_changes_state() -> None:
    """Safe mode is what every intensity is: nothing an intensity lists is of
    a class that needs both keys."""
    for intensity, checks in planner._INTENSITY_CHECKS.items():
        for tc in checks:
            assert impact.of(tc.value).impact in impact.SAFE, (intensity, tc)
    # Each destructive class is of a class that needs both keys.
    for dc in DestructiveClass:
        assert impact.of(dc.value).impact in impact.WRITES, dc


def test_the_classes_a_plan_carries() -> None:
    active = [t.value for t in planner._INTENSITY_CHECKS[ScanIntensity.ACTIVE]]
    assert impact.carried(active, keys=False, signs_in=True) == ["reads", "signs_in", "probes"]
    # A target without a login is not signed in to.
    assert impact.carried(active, keys=False) == ["reads", "probes"]
    # Reading only.
    assert impact.carried(["security_headers", "page_content"], keys=False) == ["reads"]
    # Without both keys nothing that writes is carried, whatever is listed.
    assert impact.carried(["active_sql_injection", "crawl"], keys=False) == ["reads"]
    with_keys = impact.carried(["active_sql_injection", "crawl"], keys=True)
    assert with_keys == ["reads", "changes_state", "destructive"]
    # ZAP attacks only where the plan says so.
    assert impact.carried(["zap"], keys=True) == ["reads"]
    assert impact.carried(["zap"], keys=True, zap_active=True) == ["reads", "destructive"]
    # With both keys a check sends what it sends without them and what it
    # rises to: a plan of one check carries both (a pentest round is such a
    # plan), or its own probes would be refused.
    assert impact.carried(["graphql"], keys=True) == ["reads", "probes", "destructive"]
    assert impact.carried(["access_matrix"], keys=True) == ["reads", "probes", "changes_state"]
    # A check that sends no write with both keys either carries none there.
    assert impact.carried(["session_management"], keys=True) == ["reads", "probes"]
    assert impact.carried(["graphql"], keys=False) == ["reads", "probes"]
    # The crawl of a plan that looks for parameter names asks about names
    # the site never linked: a probe, in that plan and in no other.
    assert impact.carried(["crawl"], keys=False) == ["reads"]
    assert impact.carried(["crawl"], keys=False, discovers=True) == ["reads", "probes"]
    assert impact.facts_of({"content_discovery": {"param_pages": 5}})["discovers"] is True
    assert impact.facts_of({"content_discovery": {"dirs": 5}})["discovers"] is False
    assert impact.declared_in("crawl", discovers=True).impact is impact.Impact.PROBES
    assert impact.declared_in("zap").with_keys is None


def test_a_run_carries_what_its_plan_lists_and_never_a_write_without_both_keys() -> None:
    plan = {"test_classes": ["injection_probes"], "impact": ["reads", "signs_in", "probes"]}
    assert impact.of_plan(plan, keys=False) == impact.SAFE
    # A plan that lists a class that writes, run without both keys.
    listed = {"impact": ["reads", "changes_state", "destructive"]}
    assert impact.of_plan(listed, keys=False) == {Impact.READS, Impact.SIGNS_IN}
    assert impact.of_plan(listed, keys=True) == {
        Impact.READS,
        Impact.SIGNS_IN,
        Impact.CHANGES_STATE,
        Impact.DESTRUCTIVE,
    }
    # A plan made before plans listed them: what its checks declare now.
    old = {"test_classes": ["security_headers", "input_reflection"], "crawl": True}
    assert impact.of_plan(old, keys=False) == impact.SAFE
    # A check whose class rose after approval is not carried by the approval.
    approved = {"test_classes": ["input_reflection"], "impact": ["reads"]}
    assert Impact.PROBES not in impact.of_plan(approved, keys=False)


def test_the_written_out_table_is_the_one_the_code_makes() -> None:
    """docs/impact-classes.md is generated: `python -m app.scanning.impact`
    in api/ writes it. Changing a declaration without it fails here."""
    written = Path(__file__).resolve().parents[2] / "docs" / "impact-classes.md"
    assert written.read_text(encoding="utf-8") == impact.written_out()


# ── the plan ─────────────────────────────────────────────────────────────────


def test_a_plan_lists_the_classes_it_carries(make_target) -> None:
    target = make_target()
    plan = planner.build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, target).as_dict()
    assert plan["impact"] == ["reads", "probes"]
    passive = planner.build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        target,
        only_checks=[TestClass.SECURITY_HEADERS, TestClass.PAGE_CONTENT],
    ).as_dict()
    assert passive["impact"] == ["reads"]
    both = planner.build_plan(
        ScanProfile.FULL, ScanIntensity.ACTIVE, target, destructive=True
    ).as_dict()
    assert "destructive" in both["impact"] and "changes_state" in both["impact"]


# ── the client ───────────────────────────────────────────────────────────────


def test_a_request_is_counted_under_the_class_of_what_sent_it() -> None:
    sent: list = []
    client = _client(sent=sent)
    client.now_sending("security_headers")
    client.get(f"http://{HOST}/")
    client.now_sending("injection_probes")
    client.get(f"http://{HOST}/search?q=%7B%7B7*7%7D%7D")
    client.get(f"http://{HOST}/search?q=x%0d%0ay")
    assert client.sent_by == {"security_headers": {"reads": 1}, "injection_probes": {"probes": 2}}
    assert [r.impact for r in client.records] == ["reads", "probes", "probes"]
    assert impact.totals(client.sent_by) == {"reads": 1, "probes": 2}


def test_a_class_the_plan_does_not_carry_is_refused_and_logged() -> None:
    """A plan of reading carries no probe: the request does not leave, and
    the request log says why."""
    sent: list = []
    client = _client(sent=sent, carries=["reads", "signs_in"])
    client.now_sending("injection_probes")
    with pytest.raises(ImpactRefused):
        client.get(f"http://{HOST}/search?q=%7B%7B7*7%7D%7D")
    assert sent == []
    refused = client.records[-1]
    assert not refused.allowed and refused.impact == "probes"
    assert refused.reasons == ["impact class not carried by this scan's plan: probes"]
    assert client.sent_by == {}
    # Reading is still the plan's.
    client.now_sending("page_content")
    assert client.get(f"http://{HOST}/").status == 200


def test_safe_mode_sends_no_write_whatever_is_sending() -> None:
    sent: list = []
    client = _client(sent=sent)
    for label in ("injection_probes", "crawl", "active_sql_injection", "model_requests"):
        client.now_sending(label)
        with pytest.raises(NonDestructiveViolation):
            client.request("POST", f"http://{HOST}/parcels", body=b"note=x")
    assert sent == []
    # A link named for an action is not asked for either.
    client.now_sending("crawl")
    with pytest.raises(EgressDenied):
        client.get(f"http://{HOST}/cart/delete?id=5")
    assert sent == []


def test_with_both_keys_only_what_declared_a_write_may_send_one() -> None:
    """The destructive authorization is the scan's; a write is still only
    sent by what declared that it writes. A check that reads is refused one
    in every scan."""
    sent: list = []
    client = _client(sent=sent, keys=True)
    for label in ("security_headers", "http_methods", "sensitive_files", "auth.login"):
        client.now_sending(label)
        assert not client.may_write()
        with pytest.raises(NonDestructiveViolation, match="declared that it sends nothing"):
            client.request("POST", f"http://{HOST}/parcels", body=b"note=x")
        # …and it leaves a link named for an action alone, as in safe mode.
        with pytest.raises(EgressDenied):
            client.get(f"http://{HOST}/cart/delete?id=5")
    assert sent == []
    client.now_sending("api_access_control")
    assert client.may_write()
    client.request("POST", f"http://{HOST}/parcels", body=b"note=x")
    client.now_sending("active_sql_injection")
    client.request("POST", f"http://{HOST}/parcels", body=b"note='--")
    client.get(f"http://{HOST}/parcels?id=1'--")
    # A check that rises: its reads are probes, its writes are attacks.
    client.now_sending("injection_probes")
    client.get(f"http://{HOST}/search?q=x")
    client.request("POST", f"http://{HOST}/parcels", body=b"note={{7*7}}")
    client.now_sending("crawl")
    client.get(f"http://{HOST}/cart/delete?id=5")
    assert client.sent_by == {
        "api_access_control": {"changes_state": 1},
        "active_sql_injection": {"destructive": 2},
        "injection_probes": {"probes": 1, "destructive": 1},
        "crawl": {"changes_state": 1},
    }


def test_a_plan_with_both_keys_that_does_not_carry_destructive_refuses_it() -> None:
    """Both keys permit the two classes that write; a plan still lists which
    it carries, and the run is held to that."""
    sent: list = []
    client = _client(sent=sent, keys=True, carries=["reads", "probes", "changes_state"])
    client.now_sending("api_access_control")
    client.request("POST", f"http://{HOST}/parcels", body=b"note=x")
    client.now_sending("active_sql_injection")
    with pytest.raises(ImpactRefused):
        client.request("POST", f"http://{HOST}/parcels", body=b"note='--")
    assert sent == [("POST", f"http://{HOST}/parcels")]


def test_a_post_a_person_marked_as_reading_is_a_probe() -> None:
    sent: list = []
    client = _client(sent=sent)
    client.reads_only = (r"/search",)
    client.now_sending("injection_probes")
    client.request("POST", f"http://{HOST}/search", body=b"q=x")
    assert client.sent_by == {"injection_probes": {"probes": 1}}


def test_a_client_no_run_drives_is_decided_by_its_context_alone() -> None:
    """A client built by hand names no check: nothing is counted, and both
    keys in its context are enough for a write, as before."""
    client = _client(keys=True)
    client.carries = None
    client.request("POST", f"http://{HOST}/parcels", body=b"note=x")
    assert client.sent_by == {} and client.records[-1].impact == ""
    assert client.may_write()


# ── the run's stages ─────────────────────────────────────────────────────────


def test_a_stage_says_its_class_and_what_was_sent_under_each() -> None:
    run = stages.RunStages([("auth.login", stages.AUTH), ("injection_probes", stages.CHECK)])
    sent_by = {"auth.login": {"signs_in": 3}}
    run.account(sent_by, lambda key: impact.in_plan(key, keys=False).value)
    listed = {s["key"]: s for s in run.as_list()}
    assert listed["auth.login"]["impact"] == "signs_in"
    assert listed["auth.login"]["sent"] == {"signs_in": 3}
    assert listed["injection_probes"]["impact"] == "probes"
    assert "sent" not in listed["injection_probes"]
    # Read each time the stages are listed: a later request shows.
    sent_by["injection_probes"] = {"probes": 40, "signs_in": 2}
    listed = {s["key"]: s for s in run.as_list()}
    assert listed["injection_probes"]["sent"] == {"probes": 40, "signs_in": 2}


def test_a_reports_method_paragraph_lists_what_was_sent_under_each_class() -> None:
    """The report says it where a run recorded it, in the reader's language,
    least class first — and says nothing where no run did."""
    from app.reporting import i18n

    said = i18n.method_text(
        {"coverage": {"impact_sent": {"reads": 1212, "signs_in": 4, "probes": 96}}}, "en"
    )
    assert (
        "By what a request can do to a target, the latest scan of each target sent: "
        "1,212 that read as a visitor's browser does, 4 that signed the test accounts in "
        "or out, 96 that read with input made to provoke." in said
    )
    assert "made to break in or break" not in said
    other = i18n.method_text({"coverage": {"impact_sent": {"destructive": 7}}}, "id")
    assert "7 yang dibuat untuk menerobos atau merusak" in other
    assert "latest scan of each target sent" not in i18n.method_text({"coverage": {}}, "en")
