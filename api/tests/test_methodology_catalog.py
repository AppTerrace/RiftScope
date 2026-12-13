"""The coverage catalog against the engine (the audit of 27 November 2026):
each case the audit found wrong is pinned to its sources, each fault in how a
scan is read has a scan record that overclaimed before, and the identifiers
are the guide's, in the guide's order."""

from pathlib import Path

import pytest

from app import methodology as m
from app.enums import DestructiveClass, TargetType, TestClass
from app.reporting import methodology_text as words
from tests.test_methodology import _finding, _ok, _rows, _scan

T, D = TestClass, DestructiveClass

# ── The identifiers ──────────────────────────────────────────────────────────

_AREAS = (
    ("INFO", 10),
    ("CONF", 11),
    ("IDNT", 5),
    ("ATHN", 10),
    ("ATHZ", 4),
    ("SESS", 9),
    ("INPV", 19),
    ("ERRH", 2),
    ("CRYP", 4),
    ("BUSL", 9),
    ("CLNT", 13),
    ("APIT", 1),
)


def test_the_97_and_10_identifiers_and_their_order_are_unchanged() -> None:
    wstg = [f"WSTG-{area}-{n:02d}" for area, count in _AREAS for n in range(1, count + 1)]
    api = [f"API{n}:2023" for n in range(1, 11)]
    assert len(wstg) == 97
    assert [i.id for i in m.catalog()] == wstg + api


# ── The cases of the audit's tables ──────────────────────────────────────────


def _sig(s: m.Source) -> str:
    """A source in one line: kind:key[/part]:depth[:weaknesses][~marks]."""
    out = f"{s.kind}:{s.key}" + (f"/{s.subtest}" if s.subtest else "") + f":{s.depth}"
    if s.cwes:
        out += ":" + ",".join(c.removeprefix("CWE-") for c in s.cwes)
    if s.marks:
        out += "~" + "|".join(s.marks)
    return out


_KEPT = tuple(f"input:{kind}:partly" for kind in ("hidden_changed", "readonly_changed"))

# Per case: the sources the catalog names now. What the audit called
# understated first, then overstated, then the cases a source was missing on.
EXPECTED: dict[str, tuple[str, ...]] = {
    # The engine tested it and the catalog did not say so.
    "WSTG-CONF-05": (
        "engine:nuclei:partly",
        "crawl:crawl:partly",
        "check:access_matrix:partly:862",
    ),
    "WSTG-CONF-08": ("check:well_known_files:partly:942", "engine:zap_active/20016:partly:264"),
    "WSTG-IDNT-01": ("design:permission:partly:285,306", "check:access_matrix:partly:862"),
    "WSTG-ATHN-09": (
        "attack:api_access_control/object_writes:partly:639~another account's password",
        "attack:api_access_control/object_writes:partly:613~password is changed",
    ),
    "WSTG-ATHZ-03": (
        "attack:api_access_control/registration:partly:915",
        "attack:api_access_control/function_writes:partly:269",
        "attack:api_access_control/properties:partly:915",
        "check:access_matrix:partly:862",
        "model:property_not_offered:partly:915",
    ),
    "WSTG-SESS-07": (
        "check:session_management:partly:613~no expiry|valid for a long time|without a request",
        "attack:api_access_control/forged_token:partly:613~has expired",
    ),
    "WSTG-INPV-03": (
        "check:access_matrix:partly:650",
        "engine:zap_active/10058:partly:16",
        "engine:zap_active/40038:partly:348",
    ),
    # Checks added since the audit.
    "WSTG-CLNT-12": ("check:session_management/storage:partly:922",),
    "WSTG-INPV-06": ("engine:zap_active/40015:partly:90",),
    "WSTG-INPV-07": ("engine:zap_active/90023:partly:611", "engine:zap_active/90017:partly:91"),
    "WSTG-INPV-08": ("engine:zap_active/40009:partly:97",),
    "WSTG-INPV-09": ("engine:zap_active/90021:partly:643",),
    "WSTG-CRYP-02": ("engine:zap_active/90024:partly:209",),
    "WSTG-CRYP-04": ("check:session_management:partly:347,321",),
    "WSTG-BUSL-04": (
        "attack:brute_force/wrong_passwords:partly:208",
        "attack:business_flow:partly:362",
    ),
    "WSTG-CLNT-01": ("check:input_reflection/browser:partly:79~own script writes",),
    "WSTG-CLNT-02": (
        "check:input_reflection/browser:partly:79~(confirmed in a browser)|own script writes",
    ),
    "WSTG-CLNT-06": ("check:input_reflection:partly:79~follows as an address",),
    # The catalog said "in full" for a sliver.
    "WSTG-CONF-06": ("check:http_methods:partly",),
    "WSTG-SESS-03": ("check:session_management:partly:384",),
    "WSTG-INPV-17": ("check:host_header:partly",),
    "WSTG-INPV-18": ("check:injection_probes:partly:1336", "model:template:partly:1336"),
    "WSTG-BUSL-08": ("attack:file_upload_abuse:partly",),
    "WSTG-CLNT-04": ("check:open_redirect:partly", "model:redirect:partly:601"),
    "WSTG-INFO-02": ("check:banner_disclosure:partly",),
    "WSTG-CONF-07": (
        "check:transport_security:partly",
        "check:security_headers/hsts:full~strict-transport-security",
    ),
    "WSTG-SESS-02": ("check:insecure_cookies:partly",),
    # A source was missing.
    "WSTG-ATHN-02": (
        "attack:brute_force/default_passwords:partly:1392",
        "check:session_management:partly:1392",
    ),
    "WSTG-INPV-02": ("input:special_characters:partly", "check:graphql/mutations:partly:79"),
    "WSTG-INPV-19": (
        "check:out_of_band:partly",
        "check:graphql/mutations:partly:918",
        "model:fetch:partly:918",
    ),
    "WSTG-CLNT-09": ("check:security_headers/frame_options:partly:1021~x-frame-options",),
    "API2:2023": (
        "attack:brute_force:partly",
        "attack:api_access_control/forged_token:partly:347",
        "check:session_management:partly:347,321,613",
        "check:session_management:partly:636",
    ),
    # The cases a class stood for whatever part of it ran (fault 1).
    "WSTG-IDNT-04": (
        "attack:brute_force/wrong_passwords:partly:204,208",
        "attack:brute_force/reset_form:partly:204",
    ),
    # The guide's "Determine whether the application's error messages permit
    # account enumeration": the same two tests, for what their answers show.
    "WSTG-IDNT-05": (
        "attack:brute_force/wrong_passwords:partly:204",
        "attack:brute_force/reset_form:partly:204",
    ),
    "WSTG-ATHN-03": (
        "attack:brute_force/lockout:partly:307",
        "attack:brute_force/code_step:partly:307",
        "attack:brute_force/default_passwords:partly:307",
    ),
    "WSTG-ATHN-04": (
        "attack:api_access_control/unauthenticated:partly:306",
        "check:access_matrix:partly:306",
        "check:session_management:partly:304",
        "attack:brute_force/code_step:partly:304",
        "check:session_management:partly:636",
    ),
    "WSTG-BUSL-07": (
        "attack:brute_force/lockout:partly:307",
        "attack:brute_force/default_passwords:partly:307",
    ),
    "WSTG-SESS-01": (
        "check:insecure_cookies:partly",
        "attack:api_access_control/forged_token:partly:347",
        "check:session_management:partly:347,321",
        "check:session_management:partly:330",
        "check:session_management:partly:613~after another sign-in",
    ),
    "API3:2023": (
        "attack:api_access_control/properties:partly:915",
        "attack:api_access_control/registration:partly:915",
        "model:property_not_offered:partly:915",
    ),
    "API4:2023": (
        "check:graphql/endpoint:partly:799,770",
        "check:injection_probes:partly:770",
    ),
    # The checks of 28 November: the session's lifetime and identifiers, the
    # remember-me cookie, the sign-in flow, cache deception, storage and names.
    "WSTG-ATHN-05": (
        "check:session_management/remember_me:partly:539",
        "check:session_management/remember_me:partly:1004,614~remember-me",
    ),
    "WSTG-ATHN-06": ("check:page_content:full:525", "check:access_matrix:partly:524"),
    "WSTG-CONF-10": ("check:client_scripts:partly:610",),
    "WSTG-CONF-11": ("check:client_scripts:partly:200~cloud storage",),
    # What a client's pentest found on 3 December and no test sent: a higher
    # account's function that makes or removes accounts, as a lower account.
    "WSTG-IDNT-03": ("attack:api_access_control/function_writes:partly:269",),
    "WSTG-ATHZ-02": (
        "attack:api_access_control/unauthenticated:partly:306",
        "attack:api_access_control/object_writes:partly:862",
        "attack:api_access_control/function_writes:partly:862,306",
        "check:access_matrix:partly:862",
        "design:permission:partly:285,306",
    ),
    "API5:2023": (
        "attack:api_access_control/unauthenticated:partly:306",
        "attack:api_access_control/function_writes:partly:269,862,306",
        "check:access_matrix:partly:862",
        "design:permission:partly:285,306",
    ),
}


@pytest.mark.parametrize("case", sorted(EXPECTED))
def test_a_case_of_the_audit_names_what_the_engine_does(case: str) -> None:
    assert tuple(_sig(s) for s in m.by_id()[case].sources) == EXPECTED[case]


def test_the_cases_whose_sources_are_longer_lists() -> None:
    def of(case: str) -> set[str]:
        return {_sig(s) for s in m.by_id()[case].sources}

    # Integrity checks: what a visitor is not meant to change, three ways.
    assert {
        *_KEPT,
        "attack:business_flow:partly:472",
        "attack:api_access_control/properties:partly:915",
    } <= of("WSTG-BUSL-03")
    # SQL injection: the operator of a document database has a case now.
    assert {
        "attack:active_sql_injection:partly",
        "check:injection_probes:partly:943",
        "check:graphql/endpoint:partly:89",
        "model:sql:partly:89",
        "model:query_operator:partly:943",
    } <= of("WSTG-INPV-05")
    assert "CWE-943" in m.by_id()["WSTG-INPV-05"].cwes
    # Error handling rests on one request and on what other tests provoke.
    assert "check:verbose_errors:partly" in of("WSTG-ERRH-01")
    assert of("WSTG-ERRH-02") == {
        "check:verbose_errors:partly",
        "check:graphql/endpoint:partly:209",
    }


def test_four_cases_are_covered_in_full_and_no_other() -> None:
    full = [i.id for i in m.catalog() if any(s.depth == m.FULL for s in i.sources)]
    assert full == ["WSTG-INFO-03", "WSTG-CONF-07", "WSTG-ATHN-06", "WSTG-CLNT-07"]


def test_the_cases_nothing_tests_are_a_persons() -> None:
    nobody = {i.id for i in m.catalog() if not i.sources}
    assert nobody == {
        f"WSTG-{c}"
        for c in [
            "INFO-01",
            "INFO-10",
            "CONF-09",
            "ATHN-08",
            "ATHN-10",
            "SESS-08",
            "INPV-10",
            "INPV-13",
            "INPV-16",
            "CLNT-05",
            "CLNT-08",
            "CLNT-13",
        ]
    } | {"API10:2023"}


def test_the_cases_the_web_and_api_work_leaves_to_a_person_say_why() -> None:
    """Version 2 of the table writes down why no check was written for the
    cases the web and API work (P1-6) leaves to a person, and the person's
    text says it to the reader."""
    cases = m.crosswalk().document["cases"]
    for case in (
        "WSTG-INFO-01",
        "WSTG-INFO-10",
        "WSTG-ATHN-08",
        "WSTG-ATHN-10",
        "WSTG-CLNT-05",
        "WSTG-CLNT-08",
        "WSTG-CLNT-13",
    ):
        assert not m.by_id()[case].sources and cases[case]["note"].strip(), case
        # …and the reader is told what a scan does or does not do there.
        assert "scan" in words.LEFT[case]["en"].lower(), case
        assert "pemindaian" in words.LEFT[case]["id"].lower(), case
    # The parts of a case a check does not reach say so where the case is tested in part.
    assert "is a person's" in cases["API3:2023"]["note"]
    assert "load on the target" in cases["API4:2023"]["note"]
    # What a scan cannot see of the supply chain is said on a case of A03:2025.
    assert "WSTG-INFO-08" in m.cases_of_top10("2025")["A03:2025"]
    assert "how the application is built" in words.LEFT["WSTG-INFO-08"]["en"]


# ── Fault 1: a class that ran while the part that asks the case did not ──────


def _both_keys(*classes: DestructiveClass) -> dict:
    return {"destructive": True, "plan": {"destructive_classes": [c.value for c in classes]}}


def test_a_class_does_not_stand_for_a_part_of_it_that_never_ran(db, make_target) -> None:
    target = make_target()
    target.type = TargetType.API
    db.commit()
    said = {
        "default_passwords": "ran",
        "wrong_passwords": "ran",
        "lockout": "not_run: no further account signs in through a form",
        "code_step": "not_run: the login asks for no one-time code",
        "reset_form": "not_run: the target's settings name no reset form",
    }
    _scan(
        db,
        target,
        {
            "brute_force": _ok(subtests=said),
            "api_access_control": _ok(
                subtests={
                    "unauthenticated": "ran",
                    "object_numbers": "ran",
                    "forged_token": "not_run: the scan holds no bearer token",
                    "object_writes": "not_run: no second account",
                    "properties": "not_run: the plan lists no property",
                    "registration": "not_run: no function registers an account",
                }
            ),
        },
        **_both_keys(D.BRUTE_FORCE, D.API_ACCESS_CONTROL),
    )
    rows = _rows(db, target)

    def states(case: str) -> dict[str, str]:
        return {s["name"]: s["state"] for s in rows[case]["sources"]}

    # The sign-in was sent wrong passwords: enumeration was asked, the reset form not.
    assert states("WSTG-IDNT-04") == {
        "brute_force (wrong_passwords)": m.RAN,
        "brute_force (reset_form)": m.NOT_RUN,
    }
    assert rows["WSTG-IDNT-04"]["status"] == m.PARTLY_TESTED
    # The same two tests stand for what the user-name policy's error messages show.
    assert states("WSTG-IDNT-05") == states("WSTG-IDNT-04")
    assert rows["WSTG-IDNT-05"]["status"] == m.PARTLY_TESTED
    # No code step: nothing of this run asked whether a code can be skipped.
    assert rows["WSTG-ATHN-04"]["status"] == m.PARTLY_TESTED  # the function without a session
    assert states("WSTG-ATHN-04")["brute_force (code_step)"] == m.NOT_RUN
    # A lockout was asked of the default sign-ins only.
    assert states("WSTG-ATHN-03") == {
        "brute_force (lockout)": m.NOT_RUN,
        "brute_force (code_step)": m.NOT_RUN,
        "brute_force (default_passwords)": m.RAN,
    }
    # No token, no property, no registration: these read "partly tested" before.
    assert rows["WSTG-SESS-01"]["status"] == m.NOT_TESTED
    assert rows["API3:2023"]["status"] == m.NOT_TESTED
    assert rows["WSTG-ATHN-09"]["status"] == m.NOT_TESTED
    assert rows["API2:2023"]["status"] == m.PARTLY_TESTED  # the sign-in itself was attacked
    assert states("API2:2023")["api_access_control (forged_token)"] == m.NOT_RUN
    # What it would take is said for the part, not for the class.
    assert any("bearer token" in need for need in rows["WSTG-SESS-01"]["needs"])
    assert any("registers an account" in need for need in rows["API3:2023"]["needs"])


def test_a_part_that_did_not_run_does_not_take_back_an_earlier_run_of_it(db, make_target) -> None:
    target = make_target()
    keys = _both_keys(D.BRUTE_FORCE)
    earlier = _scan(db, target, {"brute_force": _ok(subtests={"code_step": "ran"})}, age=5, **keys)
    _scan(db, target, {"brute_force": _ok(subtests={"code_step": "not_run: none"})}, **keys)
    [source] = [
        s
        for s in _rows(db, target)["WSTG-ATHN-04"]["sources"]
        if s["name"] == "brute_force (code_step)"
    ]
    assert source["state"] == m.RAN and source["scan_id"] == str(earlier.id)


def test_an_entry_that_names_no_parts_is_read_as_it_always_was(db, make_target) -> None:
    target = make_target()
    target.type = TargetType.API
    db.commit()
    _scan(
        db,
        target,
        {"brute_force": _ok(), "api_access_control": _ok()},
        **_both_keys(D.BRUTE_FORCE, D.API_ACCESS_CONTROL),
    )
    rows = _rows(db, target)
    for case in ("WSTG-IDNT-04", "WSTG-ATHN-03", "WSTG-SESS-01", "API3:2023", "WSTG-ATHN-09"):
        assert rows[case]["status"] == m.PARTLY_TESTED, case
    # A class that names its parts and is silent about one did not run it.
    _scan(
        db,
        target,
        {"api_access_control": _ok(subtests={"unauthenticated": "ran"})},
        **_both_keys(D.API_ACCESS_CONTROL),
    )
    entry = {"subtests": {"unauthenticated": "ran"}}
    token = next(s for s in m.by_id()["WSTG-SESS-01"].sources if s.subtest == "forged_token")
    assert m.subtest_ran(token, entry) == (False, "the run does not say that it ran")
    assert m.subtest_ran(token, {"subtests": {"forged_token": "not_run: no token"}}) == (
        False,
        "no token",
    )
    assert m.subtest_ran(token, {}) == (True, "the run does not say that it ran")


# ── Fault 2: ZAP reading is not ZAP attacking ────────────────────────────────

_ZAP_ONLY = (
    "WSTG-INPV-06",
    "WSTG-INPV-07",
    "WSTG-INPV-08",
    "WSTG-INPV-09",
    "WSTG-CRYP-02",
)


def test_a_run_in_which_zap_only_read_attacked_nothing(db, make_target) -> None:
    target = make_target()
    _scan(db, target, {"zap": _ok()})
    rows = _rows(db, target)
    for case in _ZAP_ONLY:
        assert rows[case]["status"] == m.NOT_TESTED, case
        assert rows[case]["needs"] == [
            "a scan with the destructive authorization in which ZAP attacks"
        ]
    # What ZAP reads is still what it read.
    assert rows["WSTG-INFO-05"]["status"] == m.PARTLY_TESTED

    rules = [r.id for r in m.zap_rules.VETTED]
    attacked = _scan(
        db,
        target,
        {"zap": _ok(attacked=["/", "/search"])},
        destructive=True,
        plan={"zap_active": True, "zap_active_rules": rules},
    )
    rows = _rows(db, target)
    for case in _ZAP_ONLY:
        assert rows[case]["status"] == m.PARTLY_TESTED, case
        assert rows[case]["sources"][0]["scan_id"] == str(attacked.id)
    assert rows["WSTG-INPV-06"]["sources"][0]["name"] == "zap_active (LDAP Injection)"


def test_zaps_attack_counts_by_rule_and_by_what_it_was_handed(db, make_target) -> None:
    target = make_target()
    # A policy without the LDAP rule; and an attack that was handed nothing.
    _scan(
        db,
        target,
        {"zap": _ok(attacked=["/"])},
        destructive=True,
        plan={"zap_active": True, "zap_active_rules": [40009]},
        age=3,
    )
    rows = _rows(db, target)
    assert rows["WSTG-INPV-06"]["status"] == m.NOT_TESTED
    assert rows["WSTG-INPV-08"]["status"] == m.PARTLY_TESTED
    other = make_target()
    _scan(db, other, {"zap": _ok(attacked=[])}, destructive=True, plan={"zap_active": True})
    row = _rows(db, other)["WSTG-INPV-06"]
    assert row["status"] == m.INCOMPLETE and "handed no request" in row["sources"][0]["detail"]
    # The plan asked for the attack and ZAP never got to it.
    third = make_target()
    _scan(
        db,
        third,
        {"zap": {"available": True, "complete": False, "detail": "not run — the budget"}},
        destructive=True,
        plan={"zap_active": True},
    )
    assert _rows(db, third)["WSTG-INPV-06"]["status"] == m.NOT_TESTED


def test_a_finding_of_zaps_attack_is_its_cases_and_one_it_read_is_not(db, make_target) -> None:
    target = make_target()
    scan = _scan(
        db, target, {"zap": _ok(attacked=["/"])}, destructive=True, plan={"zap_active": True}
    )
    # The padding-oracle rule files under CWE-209, which is error handling's.
    _finding(db, target, scan, cwe="CWE-209", test_class="zap", param="token", engine="zap")
    rows = _rows(db, target)
    assert rows["WSTG-CRYP-02"]["status"] == m.FINDING
    other = make_target()
    scan = _scan(db, other, {"zap": _ok()})
    _finding(db, other, scan, cwe="CWE-209", test_class="zap", param="zap-90022", engine="zap")
    rows = _rows(db, other)
    assert rows["WSTG-CRYP-02"]["status"] == m.NOT_TESTED
    assert rows["WSTG-ERRH-01"]["status"] == m.FINDING


# ── Fault 3: whether a browser ran ───────────────────────────────────────────


def test_the_script_in_the_page_cases_need_a_browser_that_was_asked(db, make_target) -> None:
    target = make_target()
    # The reflection check ran to the end, and says nothing of a browser.
    _scan(db, target, {"input_reflection": _ok()}, age=3)
    rows = _rows(db, target)
    assert rows["WSTG-INPV-01"]["status"] == m.PARTLY_TESTED
    for case in ("WSTG-CLNT-01", "WSTG-CLNT-02"):
        assert rows[case]["status"] == m.NOT_TESTED, case
        assert "renders pages in a browser" in rows[case]["needs"][0]
    _scan(db, target, {"input_reflection": _ok(subtests={"browser": "not_run: no browser"})})
    assert _rows(db, target)["WSTG-CLNT-01"]["status"] == m.NOT_TESTED
    _scan(db, target, {"input_reflection": _ok(subtests={"browser": "ran"})})
    rows = _rows(db, target)
    assert rows["WSTG-CLNT-01"]["status"] == m.PARTLY_TESTED
    assert rows["WSTG-CLNT-02"]["status"] == m.PARTLY_TESTED


def test_which_reflection_finding_is_which_cases(db, make_target) -> None:
    target = make_target()
    scan = _scan(db, target, {"input_reflection": _ok(subtests={"browser": "ran"})})
    _finding(db, target, scan, title="Unescaped reflection of parameter 'q'")
    rows = _rows(db, target)
    # A reflection nobody saw run: reflected XSS and HTML injection, not the
    # cases about a script that runs or a resource the page loads.
    assert rows["WSTG-INPV-01"]["status"] == m.FINDING
    assert rows["WSTG-CLNT-03"]["status"] == m.FINDING
    assert rows["WSTG-CLNT-01"]["status"] == m.PARTLY_TESTED
    assert rows["WSTG-CLNT-02"]["status"] == m.PARTLY_TESTED
    assert rows["WSTG-CLNT-06"]["status"] == m.PARTLY_TESTED
    _finding(
        db,
        target,
        scan,
        param="r",
        title="Reflected XSS in parameter 'r' (confirmed in a browser)",
        evidence="GET /?r=…\nConfirmed in a browser: the page ran the script",
    )
    rows = _rows(db, target)
    assert rows["WSTG-CLNT-02"]["status"] == m.FINDING
    assert rows["WSTG-CLNT-01"]["status"] == m.PARTLY_TESTED
    _finding(
        db,
        target,
        scan,
        param="v",
        title="Page's own script writes parameter 'v' into the page as markup",
    )
    _finding(
        db,
        target,
        scan,
        param="s",
        evidence="in an attribute (the start of src, which the browser follows as an address)",
    )
    rows = _rows(db, target)
    assert rows["WSTG-CLNT-01"]["status"] == m.FINDING
    assert rows["WSTG-CLNT-06"]["status"] == m.FINDING


# ── Fault 4: requests a model wrote, and a design's rules ────────────────────


def _wrote(judged: dict | None, **more) -> dict:
    tally = {"cases": 2, "steps": 3, "by_end": {"not_shown": 3}}
    if judged is not None:
        tally["judged"] = judged
    return {"available": True, "complete": True, "detail": "", "model": tally, **more}


def test_a_model_tested_what_an_oracle_judged_for_it_and_no_more(db, make_target) -> None:
    target = make_target()
    _scan(db, target, {"model_requests": _wrote({"sql": 2, "redirect": 1})})
    rows = _rows(db, target)
    assert rows["WSTG-INPV-05"]["status"] == m.PARTLY_TESTED
    assert rows["WSTG-CLNT-04"]["status"] == m.PARTLY_TESTED
    by_name = {s["name"]: s for s in rows["WSTG-INPV-05"]["sources"]}
    assert by_name["sql"]["kind"] == m.MODEL and by_name["sql"]["state"] == m.RAN
    assert by_name["sql"]["label"] == "requests a model wrote"
    assert by_name["query_operator"]["state"] == m.NOT_RUN
    # It wrote requests, and none of them asked this.
    assert rows["WSTG-INPV-18"]["status"] == m.NOT_TESTED
    assert rows["WSTG-INPV-12"]["status"] == m.NOT_TESTED

    # A run that does not say what was judged, and one that was cut short.
    other = make_target()
    _scan(db, other, {"model_requests": _wrote(None)})
    assert _rows(db, other)["WSTG-INPV-05"]["status"] == m.NOT_TESTED
    _scan(db, other, {"model_requests": _wrote({"sql": 1}, complete=False, detail="stopped")})
    assert _rows(db, other)["WSTG-INPV-05"]["status"] == m.INCOMPLETE


def test_a_finding_of_a_models_request_is_its_claims_case(db, make_target) -> None:
    target = make_target()
    scan = _scan(db, target, {"model_requests": _wrote({"property_not_offered": 1})})
    _finding(db, target, scan, cwe="CWE-915", test_class="model_requests", param="role")
    rows = _rows(db, target)
    # A property that was not offered: privilege escalation, by its number
    # (CWE-915 had no case of the guide's before).
    assert rows["WSTG-ATHZ-03"]["status"] == m.FINDING
    assert rows["WSTG-INPV-05"]["status"] == m.NOT_TESTED


def test_design_rules_are_a_source_by_what_was_said_of_each(db, make_target) -> None:
    target = make_target()
    target.type = TargetType.API
    db.commit()
    said = {
        "r1": {"verdict": "held", "number": "1", "kind": "permission", "why": "refused"},
        "r2": {"verdict": "not_tested", "number": "2", "kind": "ownership", "why": "no object"},
    }
    scan = _scan(db, target, {"access_matrix": _ok()}, rules=said)
    rows = _rows(db, target)
    by_kind = {s["kind"]: s for s in rows["WSTG-IDNT-01"]["sources"]}
    assert by_kind[m.DESIGN]["state"] == m.RAN and by_kind[m.DESIGN]["scan_id"] == str(scan.id)
    assert rows["WSTG-IDNT-01"]["status"] == m.PARTLY_TESTED
    # Rules about whose an object is were there, and none could be asked.
    design = next(s for s in rows["WSTG-ATHZ-04"]["sources"] if s["kind"] == m.DESIGN)
    assert design["state"] == m.CUT_SHORT and design["detail"] == "no object"
    assert next(s for s in rows["API5:2023"]["sources"] if s["kind"] == m.DESIGN)["state"] == m.RAN

    # A finding that quotes a rule is role definitions'; the matrix's own is not.
    quoted = 'Design rule 1: "Only desk staff open the daily report."\nGET /report as …'
    _finding(db, target, scan, cwe="CWE-285", test_class="access_matrix", evidence=quoted)
    assert _rows(db, target)["WSTG-IDNT-01"]["status"] == m.FINDING
    other = make_target()
    scan = _scan(db, other, {"access_matrix": _ok()})
    _finding(db, other, scan, cwe="CWE-306", test_class="access_matrix", evidence="GET /a")
    rows = _rows(db, other)
    assert rows["WSTG-IDNT-01"]["status"] == m.PARTLY_TESTED
    assert rows["WSTG-ATHN-04"]["status"] == m.FINDING
    # A scan with no rules of the design asked none.
    assert next(s for s in rows["WSTG-IDNT-01"]["sources"] if s["kind"] == m.DESIGN)["state"] == (
        m.NOT_RUN
    )


# ── Fault 5: weakness numbers and the cases they belong to ───────────────────


def test_the_weaknesses_the_engine_files_have_a_case(db, make_target) -> None:
    target = make_target()
    scan = _scan(db, target, {"injection_probes": _ok()})
    _finding(db, target, scan, cwe="CWE-943", test_class="injection_probes")
    assert _rows(db, target)["WSTG-INPV-05"]["status"] == m.FINDING
    assert "CWE-915" in m.by_id()["WSTG-ATHZ-03"].cwes
    # Request smuggling is a person's or an engine's finding: no source claims it.
    item = m.by_id()["WSTG-INPV-15"]
    assert "CWE-444" in item.cwes and all("CWE-444" not in s.cwes for s in item.sources)


def test_one_weakness_number_two_cases(db, make_target) -> None:
    target = make_target()
    target.type = TargetType.API
    db.commit()
    scan = _scan(
        db,
        target,
        {"session_management": _ok(), "security_headers": _ok(), "api_access_control": _ok()},
        **_both_keys(D.API_ACCESS_CONTROL),
    )
    # A token with no expiry is the timeout case's, not the logout case's.
    _finding(
        db,
        target,
        scan,
        cwe="CWE-613",
        test_class="session_management",
        title="Session token carries no expiry",
        param="token-expiry",
    )
    rows = _rows(db, target)
    assert rows["WSTG-SESS-07"]["status"] == m.FINDING
    assert rows["WSTG-SESS-06"]["status"] == m.PARTLY_TESTED
    assert rows["API2:2023"]["status"] == m.FINDING
    _finding(
        db,
        target,
        scan,
        cwe="CWE-613",
        test_class="session_management",
        title="Session is still accepted after logout",
        param="sid",
    )
    assert _rows(db, target)["WSTG-SESS-06"]["status"] == m.FINDING

    # A missing opener policy is filed under CWE-1021 and is no clickjacking.
    _finding(
        db,
        target,
        scan,
        cwe="CWE-1021",
        test_class="security_headers",
        param="cross-origin-opener-policy",
        title="Missing Cross-Origin-Opener-Policy header",
    )
    rows = _rows(db, target)
    assert rows["WSTG-CLNT-09"]["status"] == m.PARTLY_TESTED
    assert rows["WSTG-CONF-02"]["status"] == m.FINDING
    assert rows["WSTG-CONF-07"]["status"] == m.TESTED
    _finding(
        db,
        target,
        scan,
        cwe="CWE-1021",
        test_class="security_headers",
        param="x-frame-options",
        title="Missing X-Frame-Options header",
    )
    assert _rows(db, target)["WSTG-CLNT-09"]["status"] == m.FINDING
    # …and one a person entered by hand under that number still is.
    other = make_target()
    _finding(db, other, None, cwe="CWE-1021", test_class="", is_manual=True)
    assert _rows(db, other)["WSTG-CLNT-09"]["status"] == m.FINDING

    # Of what the API access class files under CWE-639, one thing is the
    # password case's.
    _finding(
        db,
        target,
        scan,
        cwe="CWE-639",
        test_class="api_access_control",
        title="API function lets another account change an object that is not its own",
    )
    rows = _rows(db, target)
    assert rows["WSTG-ATHZ-04"]["status"] == m.FINDING
    assert rows["WSTG-ATHN-09"]["status"] == m.PARTLY_TESTED
    _finding(
        db,
        target,
        scan,
        cwe="CWE-639",
        test_class="api_access_control",
        title="API function lets one account set another account's password",
    )
    assert _rows(db, target)["WSTG-ATHN-09"]["status"] == m.FINDING


def test_a_rule_that_is_switched_off_reported_nothing(db, make_target) -> None:
    target = make_target()
    _scan(db, target, {"security_headers": _ok(rules=["content-security-policy"])})
    rows = _rows(db, target)
    assert rows["WSTG-CONF-07"]["status"] == m.NOT_TESTED
    assert rows["WSTG-CLNT-09"]["status"] == m.NOT_TESTED
    assert rows["WSTG-CONF-02"]["status"] == m.PARTLY_TESTED
    _scan(
        db,
        target,
        {"security_headers": _ok(rules=["strict-transport-security", "x-frame-options"])},
    )
    rows = _rows(db, target)
    assert rows["WSTG-CONF-07"]["status"] == m.TESTED
    assert rows["WSTG-CLNT-09"]["status"] == m.PARTLY_TESTED


_SCANNING = Path(__file__).resolve().parents[1] / "app" / "scanning"
# Where the engine writes the words a source is narrowed by.
_WRITTEN_IN = {
    "another account's password": "api_objects.py",
    "after logout": "session_checks.py",
    "no expiry": "session_checks.py",
    "valid for a long time": "session_checks.py",
    "without a request": "session_lifetime.py",
    "after another sign-in": "session_lifetime.py",
    "password is changed": "session_lifetime.py",
    "has expired": "token_attacks.py",
    "remember-me": "session_lifetime.py",
    "cloud storage": "storage_names.py",
    "own script writes": "dom_xss.py",
    "(confirmed in a browser)": "xss_confirm.py",
    "follows as an address": "reflection.py",
    "strict-transport-security": "header_rules.py",
    "x-frame-options": "header_rules.py",
    "older-version": "api_versions.py",
    "Registration takes a property": "api_registration.py",
}


def test_the_words_a_source_is_narrowed_by_are_the_engines_own() -> None:
    """A finding is told apart by words the engine writes into it: a check
    that is reworded has to be reworded here too."""
    used = {mark for item in m.catalog() for s in item.sources for mark in s.marks}
    assert used == set(_WRITTEN_IN)
    for mark, module in _WRITTEN_IN.items():
        assert mark in (_SCANNING / module).read_text(encoding="utf-8"), (mark, module)


# ── Fault 6: what is left to a person, against what the code does ────────────

# Sentences the catalog carried that the engine contradicts: (case, English,
# Indonesian).
_NO_LONGER_SAID = (
    ("WSTG-INFO-06", "requests a script sends that the crawl did not see", "tidak terlihat oleh"),
    ("WSTG-ATHZ-01", "in a body or a cookie", "atau cookie, dan pengodean"),
    ("WSTG-ATHZ-02", "and sends no form as another role", "tidak mengirim formulir sebagai"),
    ("WSTG-INPV-01", "a header or a cookie", "header, atau cookie"),
    ("WSTG-INPV-05", "inputs in headers, cookies and JSON bodies", "cookie, dan badan JSON"),
    ("WSTG-INPV-12", "Inputs in headers, cookies and JSON bodies", "cookie, dan badan JSON"),
    ("WSTG-CLNT-03", "Markup written into the page by its own scripts.", "oleh skripnya sendiri."),
)


def test_what_is_left_to_a_person_does_not_contradict_the_engine() -> None:
    for case, english, indonesian in _NO_LONGER_SAID:
        assert english not in words.LEFT[case]["en"], case
        assert indonesian not in words.LEFT[case]["id"], case
    # The reset case says what a scan does send now.
    assert "sets a password for one account as the other" in words.LEFT["WSTG-ATHN-09"]["en"]
    assert "menetapkan kata sandi" in words.LEFT["WSTG-ATHN-09"]["id"]
    # A case that was "in full" and carried a text is covered in part now.
    assert all(s.depth == m.PARTLY for s in m.by_id()["WSTG-SESS-03"].sources)
    assert "hands out a token" in words.LEFT["WSTG-SESS-03"]["en"]
    # Every case that names ZAP's attack alone says so to the person.
    for case in _ZAP_ONLY:
        assert "ZAP" in words.LEFT[case]["en"] and "ZAP" in words.LEFT[case]["id"], case


# ── Checks added since the audit ─────────────────────────────────────────────


def test_the_storage_case_needs_a_browser_that_signed_in(db, make_target) -> None:
    target = make_target()
    # The session checks ran and say nothing of the storage: not read.
    _scan(db, target, {"session_management": _ok()}, age=3)
    rows = _rows(db, target)
    assert rows["WSTG-CLNT-12"]["status"] == m.NOT_TESTED
    assert "browser goes through" in rows["WSTG-CLNT-12"]["needs"][0]
    # The token cases do not rest on the browser.
    assert rows["WSTG-SESS-07"]["status"] == m.PARTLY_TESTED
    _scan(
        db,
        target,
        {
            "session_management": _ok(
                subtests={"storage": "not_run: no account was signed in by the scan's browser"}
            )
        },
        age=2,
    )
    assert _rows(db, target)["WSTG-CLNT-12"]["status"] == m.NOT_TESTED
    scan = _scan(db, target, {"session_management": _ok(subtests={"storage": "ran"})})
    assert _rows(db, target)["WSTG-CLNT-12"]["status"] == m.PARTLY_TESTED
    _finding(
        db,
        target,
        scan,
        cwe="CWE-922",
        test_class="session_management",
        title="Session token is kept in the browser's storage",
        param="token-storage",
    )
    assert _rows(db, target)["WSTG-CLNT-12"]["status"] == m.FINDING


def test_a_long_lived_token_is_the_timeout_cases_and_a_head_bypass_verb_tamperings(
    db, make_target
) -> None:
    target = make_target()
    scan = _scan(db, target, {"session_management": _ok(), "access_matrix": _ok()})
    rows = _rows(db, target)
    assert rows["WSTG-INPV-03"]["status"] == m.PARTLY_TESTED
    assert rows["WSTG-INPV-03"]["sources"][0]["name"] == "access_matrix"
    _finding(
        db,
        target,
        scan,
        cwe="CWE-613",
        test_class="session_management",
        title="Session token is valid for a long time",
        param="token-lifetime",
    )
    rows = _rows(db, target)
    assert rows["WSTG-SESS-07"]["status"] == m.FINDING
    assert rows["WSTG-SESS-06"]["status"] == m.PARTLY_TESTED
    _finding(
        db,
        target,
        scan,
        cwe="CWE-650",
        test_class="access_matrix",
        title="Access to a page is refused for GET and not for HEAD",
        param="method",
        endpoint="/admin",
    )
    rows = _rows(db, target)
    assert rows["WSTG-INPV-03"]["status"] == m.FINDING
    # The methods case holds the same weakness number.
    assert rows["WSTG-CONF-06"]["status"] == m.FINDING


def test_one_weakness_number_four_cases_by_what_each_finding_says(db, make_target) -> None:
    """CWE-613 is the logout case's number; four findings of 28 November carry
    it and are other cases' by their words — also where they are filed by a
    check the logout case does not name."""
    target = make_target()
    target.type = TargetType.API
    db.commit()
    scan = _scan(
        db,
        target,
        {"session_management": _ok(), "api_access_control": _ok()},
        **_both_keys(D.API_ACCESS_CONTROL),
    )
    rows = _rows(db, target)
    assert rows["WSTG-SESS-06"]["status"] == m.PARTLY_TESTED
    cases = {
        "Session is still signed in after a stated time without a request": (
            "session_management",
            "idle-session",
            "WSTG-SESS-07",
        ),
        "Earlier session stays signed in after another sign-in, and no page says so": (
            "session_management",
            "concurrent-sessions",
            "WSTG-SESS-01",
        ),
        "API accepts a token that says it has expired": (
            "api_access_control",
            "exp",
            "WSTG-SESS-07",
        ),
        "Session stays signed in after the account's password is changed": (
            "api_access_control",
            "password-change",
            "WSTG-ATHN-09",
        ),
    }
    for title, (check, param, case) in cases.items():
        found = _finding(
            db, target, scan, cwe="CWE-613", test_class=check, title=title, param=param
        )
        rows = _rows(db, target)
        assert rows[case]["status"] == m.FINDING, title
        assert rows["WSTG-SESS-06"]["status"] == m.PARTLY_TESTED, title
        db.delete(found)
        db.commit()
    # …and a person's finding under the number is still the logout case's.
    _finding(db, target, None, cwe="CWE-613", test_class="", is_manual=True, title="Logout")
    assert _rows(db, target)["WSTG-SESS-06"]["status"] == m.FINDING


def test_the_parts_of_the_session_checks_a_sign_in_offers(db, make_target) -> None:
    target = make_target()
    _scan(db, target, {"session_management": _ok()}, age=3)
    rows = _rows(db, target)
    # Not said to have run: not run.
    assert rows["WSTG-ATHN-05"]["status"] == m.NOT_TESTED
    assert "remember the visitor" in rows["WSTG-ATHN-05"]["needs"][0]
    said = {
        "storage": "not_run: no account was signed in by the scan's browser",
        "remember_me": "ran",
        "sign_in_flow": "not_run: no sign-in through an identity provider was traced",
    }
    _scan(db, target, {"session_management": _ok(subtests=said)})
    rows = _rows(db, target)
    assert rows["WSTG-ATHN-05"]["status"] == m.PARTLY_TESTED
    states = {s["name"]: s["state"] for s in rows["WSTG-SESS-05"]["sources"]}
    assert states["session_management (sign_in_flow)"] == m.NOT_RUN


# ── Fault 7: an API with no GraphQL endpoint ─────────────────────────────────


def test_an_api_without_graphql_was_not_asked_about_resource_consumption(db, make_target) -> None:
    target = make_target()
    target.type = TargetType.API
    db.commit()
    # The GraphQL check looked, found no endpoint and ended complete.
    _scan(db, target, {"graphql": _ok()}, age=2)
    rows = _rows(db, target)
    assert rows["API4:2023"]["status"] == m.NOT_TESTED
    assert "GraphQL endpoint" in rows["API4:2023"]["needs"][0]
    # Looking for an endpoint is still part of the guide's GraphQL case.
    assert rows["WSTG-APIT-01"]["status"] == m.PARTLY_TESTED
    assert rows["WSTG-ERRH-02"]["status"] == m.NOT_TESTED
    _scan(db, target, {"graphql": _ok(endpoint="/graphql", asked_by="POST")})
    rows = _rows(db, target)
    assert rows["API4:2023"]["status"] == m.PARTLY_TESTED
    # Mutations are written into only where a plan listed them.
    assert rows["WSTG-INPV-02"]["status"] == m.NOT_TESTED
    _scan(db, target, {"graphql": _ok(endpoint="/graphql", mutations_sent=[])})
    assert _rows(db, target)["WSTG-INPV-02"]["status"] == m.PARTLY_TESTED
