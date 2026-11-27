"""Facts about the target (app/scanning/facts.py) and the follow-ups they
start (app/scanning/followups.py): what a run keeps of what it learned, what
it then does with it, and what it lists as a step it was not allowed to take."""

from __future__ import annotations

import http.server
import threading
from urllib.parse import urlsplit

import pytest

from app.enums import DestructiveClass, ScanIntensity, ScanProfile, ScanStatus, TestClass
from app.models import TargetFact
from app.rbac import Role
from app.scanning import facts, followups, runner, tactics
from app.scanning import settings as scan_settings
from app.scanning.planner import build_plan

from .test_scan_engine import _approved_scan
from .test_scans import _ready_scannable_target

SQL = DestructiveClass.ACTIVE_SQL_INJECTION.value


# ── notes ────────────────────────────────────────────────────────────────────


def test_a_run_keeps_each_fact_once_and_what_a_tactic_hands_over() -> None:
    notes = facts.Notes()
    assert notes.add(facts.DATABASE, "MySQL", "GET /shop (cookie currency)", "sql.error")
    assert not notes.add(facts.DATABASE, "MySQL", "GET /shop (cookie currency)")  # known
    assert not notes.add("rumour", "something")  # not a kind of fact
    assert not notes.add(facts.FILTER, "   ")  # nothing to keep
    learned = [
        tactics.Fact(tactics.REFLECTS, "attribute", ("GET", "/thanks", "header", "Referer"), "x"),
        tactics.Fact(tactics.EVALUATES, "{{ … }}", ("GET", "/", "cookie", "nick")),
    ]
    assert notes.take(learned) == 2 and notes.take(learned) == 0
    assert notes.known(facts.DATABASE) == "MySQL" and notes.known(facts.PROOF) == ""
    assert [f.place for f in notes.of(facts.REFLECTS)] == ["GET /thanks (header Referer)"]
    doc = notes.document(masked=lambda text: text.replace("currency", "[masked]"))
    assert doc[0] == {
        "kind": "database",
        "value": "MySQL",
        "place": "GET /shop (cookie [masked])",
        "by": "sql.error",
    }


def test_what_a_run_learned_is_the_targets_and_seen_again_is_not_new(
    db, make_target, make_project
) -> None:
    target = make_target(ready=True)
    plan = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, target)
    first, second = _approved_scan(db, target, plan), _approved_scan(db, target, plan)
    doc = [
        {"kind": "technology", "value": "server: nginx", "place": "", "by": "response header"},
        {"kind": "database", "value": "MySQL", "place": "GET /shop (cookie currency)", "by": "t"},
        {"kind": "nonsense", "value": "x"},
        {"kind": "filter", "value": ""},
    ]
    assert facts.store(db, target.id, first.id, doc) == 2
    db.commit()
    more = [*doc, {"kind": "credential", "value": "aws_access_key", "place": "/static/app.js"}]
    assert facts.store(db, target.id, second.id, more) == 1
    db.commit()
    rows = {row.value: row for row in facts.of_target(db, target.id)}
    assert set(rows) == {"server: nginx", "MySQL", "aws_access_key"}
    assert (rows["MySQL"].first_scan_id, rows["MySQL"].last_scan_id) == (first.id, second.id)
    assert rows["aws_access_key"].first_scan_id == second.id
    assert db.query(TargetFact).count() == 3


# ── rules ────────────────────────────────────────────────────────────────────


def _notes(*added) -> facts.Notes:
    notes = facts.Notes()
    for kind, value, place in added:
        notes.add(kind, value, place)
    return notes


def test_every_rule_is_code_with_a_tier_and_a_family_a_plan_can_hold() -> None:
    families = {t.value for t in TestClass} | {d.value for d in DestructiveClass}
    assert len({r.key for r in followups.RULES}) == len(followups.RULES) >= 8
    for rule in followups.RULES:
        assert rule.family in families and rule.tier in followups.NEEDS and len(rule.then) > 20
    assert followups.MAX_DEPTH == 3


def test_a_database_error_at_a_place_starts_the_sql_class_there_where_the_run_may() -> None:
    notes = _notes(
        (facts.DATABASE, "MySQL", "GET /shop (cookie currency)"),
        (facts.DATABASE, "PostgreSQL", ""),  # known of the target, at no place
    )
    with_keys = followups.Held(both_keys=True, families=frozenset({SQL}))
    [step] = followups.in_this_run(notes, with_keys)
    assert (step.rule.key, step.place) == ("sql_at_the_error", "GET /shop (cookie currency)")
    assert followups.next_steps(notes, with_keys, {(step.rule.key, step.place)}) == []

    # Without both keys it is a step the scan was not allowed to take.
    read_only = followups.Held(both_keys=False, families=frozenset({"input_reflection"}))
    assert followups.in_this_run(notes, read_only) == []
    [listed] = followups.next_steps(notes, read_only, set())
    assert listed["rule"] == "sql_at_the_error" and listed["tier"] == "both_keys"
    assert listed["place"] == "GET /shop (cookie currency)"
    assert "destructive authorization" in listed["needs"]

    # With both keys and a plan that left the class out: a plan that includes it.
    other = followups.Held(both_keys=True, families=frozenset({"command_injection"}))
    assert "active sql injection" in followups.next_steps(notes, other, set())[0]["needs"]


def test_what_a_run_holds_beside_its_facts_starts_steps_too() -> None:
    held = followups.Held(
        families=frozenset({"access_matrix"}),
        login_forms=("/login",),
        upload_forms=("/profile/avatar",),
        seen_calls=14,
        accounts=1,
    )
    steps = {s["rule"]: s for s in followups.next_steps(facts.Notes(), held, set())}
    assert steps["default_password_at_a_login"]["place"] == "/login"
    assert steps["upload_at_an_upload_form"]["place"] == "/profile/avatar"
    # The calls the browser saw are asked as other accounts — where there is one.
    assert (
        steps["seen_calls_as_other_accounts"]["needs"] == "a second account of the target to ask as"
    )
    two = followups.Held(families=frozenset({"access_matrix"}), seen_calls=14, accounts=2)
    assert [s.rule.key for s in followups.in_this_run(facts.Notes(), two)] == [
        "seen_calls_as_other_accounts"
    ]


def test_a_fact_that_does_not_fit_a_rule_starts_nothing() -> None:
    notes = _notes(
        (facts.EVALUATES, "query operators", "GET /reviews (query id)"),  # not a command
        (facts.REDIRECTS, "to any address", "GET /go (query to)"),  # no allow-list
        (facts.TECHNOLOGY, "server: nginx", ""),
    )
    assert followups.due(notes, followups.Held()) == []
    notes = _notes((facts.EVALUATES, "{{ … }} (Jinja2)", "GET / (cookie nick)"))
    [step] = followups.due(notes, followups.Held())
    assert step.rule.key == "command_where_a_value_is_run"


def test_only_so_many_next_steps_are_listed() -> None:
    notes = _notes(*((facts.DATABASE, "MySQL", f"GET /p{n} (cookie c)") for n in range(80)))
    assert len(followups.next_steps(notes, followups.Held(), set())) == followups.MAX_NEXT_STEPS


# ── a whole scan ─────────────────────────────────────────────────────────────

_MYSQL = "You have an error in your SQL syntax; check the manual near ''' at line 1"


class _ComplainsAboutACookie(http.server.BaseHTTPRequestHandler):
    """A shop whose page reads a cookie into a query, and has a sign-in form."""

    server_version = "ShopServer/1.4"

    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        currency = ""
        for pair in (self.headers.get("Cookie") or "").split("; "):
            if pair.startswith("currency="):
                currency = pair.split("=", 1)[1]
        broken = currency.count("'") % 2 == 1 or currency.count("%27") % 2 == 1
        self.send_response(500 if broken else 200 if path in ("/", "/login") else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "currency=EUR; Path=/")
        self.end_headers()
        body = (
            f"<html>{_MYSQL}</html>"
            if broken
            else '<html><a href="/login">Sign in</a>'
            '<form action="/login" method="post"><input name="user">'
            '<input name="pw" type="password"></form></html>'
        )
        self.wfile.write(body.encode())


@pytest.fixture
def shop_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ComplainsAboutACookie)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()


def test_a_read_only_scan_keeps_what_it_learned_and_lists_what_it_could_not_do(
    db, make_project, make_user, login, shop_server
) -> None:
    target = _ready_scannable_target(db, make_project, shop_server)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        target,
        settings=scan_settings.ScanSettings(rate_active=50, crawl_max_pages=5),
        crawl=True,
    )
    scan = _approved_scan(db, target, plan)
    runner.execute(db, scan, detach=False)
    assert scan.status == ScanStatus.COMPLETED, scan.error

    reader = login(make_user(Role.TESTER))
    learned = reader.get(f"/api/targets/{target.id}/facts").json()
    by_kind = {(f["kind"], f["value"]) for f in learned}
    seen_at = {f["place"]: f for f in learned if (f["kind"], f["value"]) == ("database", "MySQL")}
    # The cookie is set on every page, and the complaint was heard at each.
    assert "GET / (cookie currency)" in seen_at
    assert seen_at["GET / (cookie currency)"]["first_scan_id"] == str(scan.id)
    assert any(k == "technology" and "ShopServer/1.4" in v for k, v in by_kind)

    steps = reader.get(f"/api/scans/{scan.id}/next-steps").json()["steps"]
    by_rule = {s["rule"]: s for s in steps}
    # The database's complaint was established read-only; what a scan with
    # both keys would do next at that place is said, not done.
    assert by_rule["sql_at_the_error"]["place"].endswith("(cookie currency)")
    assert {s["place"] for s in steps if s["rule"] == "sql_at_the_error"} >= {
        "GET / (cookie currency)"
    }
    assert "destructive authorization" in by_rule["sql_at_the_error"]["needs"]
    assert by_rule["default_password_at_a_login"]["place"] == "/login"
    # Nothing but GET was sent.
    from app.models import ScanRequest

    methods = {r.method for r in db.query(ScanRequest).filter(ScanRequest.scan_id == scan.id)}
    assert methods <= {"GET", "HEAD", "OPTIONS"}

    # A client viewer of another organization reads neither.
    assert login(make_user(Role.CLIENT_VIEWER, email="cv@example.test")).get(
        f"/api/scans/{scan.id}/next-steps"
    ).status_code in (403, 404)


def test_with_both_keys_the_sql_class_begins_where_the_database_complained(
    db, make_project, make_user, login, shop_server
) -> None:
    from datetime import UTC, datetime

    from app.models import Finding

    target = _ready_scannable_target(db, make_project, shop_server)
    project = target.project
    project.allow_destructive = True
    project.destructive_authorized_at = datetime.now(UTC)
    db.commit()
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        target,
        destructive=True,
        settings=scan_settings.ScanSettings(rate_active=50, crawl_max_pages=5),
        crawl=True,
    )
    assert SQL in [str(d) for d in plan.destructive_classes]
    scan = _approved_scan(db, target, plan)
    scan.destructive = True
    db.commit()
    runner.execute(db, scan, detach=False)
    assert scan.status == ScanStatus.COMPLETED, scan.error

    found = db.query(Finding).filter(Finding.target_id == target.id, Finding.cwe == "CWE-89").all()
    at_the_cookie = [f for f in found if f.param == "currency (cookie)" and f.endpoint == "/"]
    # One finding: what the class with both keys saw at the place is the
    # finding the read-only tactic had filed, seen again.
    [finding] = at_the_cookie
    by_class = {"input_reflection": finding}
    # The class was aimed at that place, and sent it its own requests there.
    from app.models import ScanRequest

    sent = db.query(ScanRequest).filter(
        ScanRequest.scan_id == scan.id, ScanRequest.check == SQL, ScanRequest.allowed.is_(True)
    )
    assert sent.count() > 0 and scan.engines[SQL]["requests"] > 0

    reader = login(make_user(Role.TESTER))
    steps = reader.get(f"/api/scans/{scan.id}/next-steps").json()["steps"]
    # Taken in this run: not listed as a step it was not allowed to take.
    assert not [
        s for s in steps if s["rule"] == "sql_at_the_error" and "(cookie currency)" in s["place"]
    ]

    # Steps to see the read-only finding again, from the proof that was kept.
    shown = reader.get(f"/api/findings/{by_class['input_reflection'].id}/steps").json()["steps"]
    assert [s["role"] for s in shown] == ["compared", "proof"]
    assert [s["n"] for s in shown] == [1, 2]
    assert shown[0]["says"].startswith("Send the request it is compared with (two quotes")
    assert shown[1]["says"].startswith("Send the request that shows it (one quote")
    assert shown[1]["status"] == 500 and shown[1]["curl"].startswith("curl -i -X GET ")
    # A Cookie header is stored masked whatever it holds: the step names the
    # cookie, and its sentence says what was written into it.
    assert "Cookie: currency=[REDACTED:credential]" in shown[1]["curl"]


# ── a retest asks where the finding was found ────────────────────────────────


def test_a_finding_at_a_cookie_is_retested_at_the_cookie(
    db, make_project, make_user, shop_server, monkeypatch
) -> None:
    """Asked the page's own way (a query parameter named "currency (cookie)"),
    a retest would see nothing and call the finding fixed while it stands."""
    from app.models import Finding
    from app.scanning import retest

    target = _ready_scannable_target(db, make_project, shop_server)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        target,
        settings=scan_settings.ScanSettings(rate_active=50),
        only_checks=[TestClass.INPUT_REFLECTION],
    )
    scan = _approved_scan(db, target, plan)
    runner.execute(db, scan, detach=False)
    assert scan.status == ScanStatus.COMPLETED, scan.error
    finding = (
        db.query(Finding)
        .filter(Finding.target_id == target.id, Finding.param == "currency (cookie)")
        .one()
    )
    assert retest.is_retestable(finding)
    sent = retest.Sent()
    assert retest.retest_finding(db, finding, sent=sent) is True
    # What showed it again is kept as the retest's own proof.
    assert sent.exchanges and all(e["role"] == "retest" for e in sent.exchanges)

    # Fixed: the application no longer reads the cookie into its query.
    monkeypatch.setattr(_ComplainsAboutACookie, "do_GET", _fixed_shop)
    assert retest.retest_finding(db, finding) is False


def _fixed_shop(self) -> None:
    self.send_response(200)
    self.send_header("Content-Type", "text/html; charset=utf-8")
    self.send_header("Set-Cookie", "currency=EUR; Path=/")
    self.end_headers()
    self.wfile.write(b"<html>prices</html>")


def test_a_finding_in_a_marked_functions_body_is_not_retested_by_guessing(db, make_target) -> None:
    from types import SimpleNamespace

    from app.scanning import retest

    finding = SimpleNamespace(param="q (JSON field)", title="x", endpoint="/api/search")
    with pytest.raises(retest.RetestInconclusive, match="a scan scoped to that function"):
        retest._place_of(
            TestClass.INPUT_REFLECTION, finding, ["https://t.example/api/search"], None
        )
    # A finding of the page's own check is asked the page's own way.
    plain = SimpleNamespace(param="q", title="Unescaped reflection of parameter 'q'", endpoint="/s")
    assert (
        retest._place_of(TestClass.INPUT_REFLECTION, plain, ["https://t.example/s"], None) is None
    )
    assert (
        retest._place_of(TestClass.SECURITY_HEADERS, plain, ["https://t.example/s"], None) is None
    )
